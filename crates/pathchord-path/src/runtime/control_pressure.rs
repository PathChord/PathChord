//! Local work waiting for peer receipts, separate from the wire sequence
//! window. Never await capacity inside the actor that consumes those receipts.
use super::*;

// Stop accepting opens before exhausting space for already admitted work.
// Allow a TCP open, FIN and RST, a UDP open and close, and one Session close.
const ADMISSION_THRESHOLD: usize = MAX_SESSION_STREAMS;
const MAX_DEFERRED_CONTROLS: usize = ADMISSION_THRESHOLD + 5 * MAX_SESSION_STREAMS + 1;

#[derive(Default)]
pub(super) struct ControlPressure {
    // No DATA ACK can be deferred here: the retirement proof bounds the
    // sender's entire unconfirmed ACK history to one peer control window.
    controls: VecDeque<SessionControlEntry>,
    // Absolute credit only grows. Keep the Stream ID, then use its latest
    // limits when a slot becomes available, preserving Session monotonicity.
    windows: BTreeSet<StreamId>,
    incoming: VecDeque<(PathId, StreamData, OwnedSemaphorePermit)>,
}

impl ControlPressure {
    pub(super) fn retire(&mut self, id: StreamId) -> bool {
        self.incoming.retain(|(_, data, _)| data.stream_id != id);
        // A retired Stream can no longer advertise released Session credit.
        self.windows.remove(&id)
    }

    pub(super) fn accepts_open(&self) -> bool {
        self.controls.len() < ADMISSION_THRESHOLD
    }

    pub(super) fn wait_for_window(&mut self, id: StreamId) {
        self.windows.insert(id);
    }

    pub(super) fn has_held_data(&self) -> bool {
        !self.incoming.is_empty()
    }
}

impl SessionControlEntry {
    fn cancel_if_matching(
        &mut self,
        flow: SessionControlFlow,
        limits: ProtocolLimits,
    ) -> Result<bool, SessionRuntimeError> {
        if let Self::Control(control) = self
            && session_control_flow(control, limits)? == Some(flow)
        {
            *self = Self::Cancel(SessionControlCancel {
                sequence: control.sequence,
                flow,
            });
            return Ok(true);
        }
        Ok(false)
    }
}

impl SessionActor {
    /// Replace allocated operations in place, including locally queued ones.
    /// Preserve the ordered prefix and expose only the opaque flow ID.
    pub(super) fn cancel_pending_flow_controls(
        &mut self,
        flow: SessionControlFlow,
    ) -> Result<(), SessionRuntimeError> {
        for (_, pending) in self.session_control_sender.pending_mut() {
            if pending.message.cancel_if_matching(flow, self.limits)? {
                pending.eligible_paths = None;
                pending.last_sent_at = Instant::now()
                    .checked_sub(MIN_RETRANSMISSION_TIMEOUT)
                    .unwrap_or_else(Instant::now);
            }
        }
        for deferred in &mut self.pressure.controls {
            deferred.cancel_if_matching(flow, self.limits)?;
        }
        Ok(())
    }

    pub(super) fn has_control_slot(&self) -> bool {
        self.session_control_sender.pending_len() < MAX_SESSION_CONTROL_MESSAGES
    }

    pub(super) fn next_outgoing_control(&self) -> u64 {
        self.session_control_sender.next_sequence() + self.pressure.controls.len() as u64
    }

    pub(super) fn control_pending(&self, seq: u64) -> bool {
        self.session_control_sender.get_pending(seq).is_some()
            || (self.session_control_sender.next_sequence()..self.next_outgoing_control())
                .contains(&seq)
    }

    pub(super) fn receiver_blocked(&self, id: StreamId) -> bool {
        // Always leave a command slot for FIN, including a FIN attached to
        // the DATA frame that closes a gap in the reorder buffer.
        !self.has_control_slot()
            || self
                .streams
                .get(&id)
                .is_some_and(|stream| stream.commands.capacity() < 2)
    }

    pub(super) fn hold_data(&mut self, path_id: PathId, data: StreamData) {
        // Bound both bytes and metadata. Beyond these limits no offset is
        // advanced and no ACK is sent, so the sender retains the data for retry.
        if self.streams.contains_key(&data.stream_id)
            && self.pressure.incoming.len() < FRAME_QUEUE_CAPACITY
            // Replicas and exact retries share one reservation. A stalled
            // writer must not take the other Streams' remaining credit.
            && !self.pressure.incoming.iter().any(|(_, held, _)| held == &data)
            && let Ok(permit) = self
                .inbound_budget
                .clone()
                .try_acquire_many_owned(data.data.len() as u32)
        {
            self.pressure.incoming.push_back((path_id, data, permit));
        }
    }

    pub(super) async fn queue_outgoing_control(
        &mut self,
        entry: SessionControlEntry,
    ) -> Result<(), SessionRuntimeError> {
        if !self.has_control_slot() {
            if self.pressure.controls.len() >= MAX_DEFERRED_CONTROLS {
                return Err(SessionRuntimeError::WireBudgetExhausted);
            }
            self.pressure.controls.push_back(entry);
            return Ok(());
        }
        self.submit_control(entry).await
    }

    async fn submit_control(
        &mut self,
        entry: SessionControlEntry,
    ) -> Result<(), SessionRuntimeError> {
        let sequence = entry.sequence();
        let message = entry.message();
        let actual = self.session_control_sender.enqueue(PendingSessionControl {
            emitted: Arc::default(),
            retry_round: 0,
            message: entry,
            eligible_paths: None,
            last_sent_at: Instant::now(),
        })?;
        debug_assert_eq!(actual, sequence);
        if let Err(error) = self.send_control_copies(message, None, 0).await {
            if !matches!(
                error,
                SessionRuntimeError::PathClosed
                    | SessionRuntimeError::Multipath(MultipathError::NoSchedulablePath)
            ) {
                return Err(error);
            }
            self.cancel_unroutable_flows().await?;
        }
        Ok(())
    }

    pub(super) async fn resume_after_receipt(&mut self) -> Result<(), SessionRuntimeError> {
        while self.has_control_slot()
            && let Some(entry) = self.pressure.controls.pop_front()
        {
            self.submit_control(entry).await?;
        }
        if self.is_closing() {
            return Ok(());
        }
        self.resume_held_data().await?;
        while self.has_control_slot()
            && let Some(id) = self.pressure.windows.pop_first()
        {
            self.send_window(id).await?;
        }
        Ok(())
    }

    pub(super) async fn resume_held_data(&mut self) -> Result<(), SessionRuntimeError> {
        // Visit each waiting frame at most once. A busy local writer must
        // not block the other Streams or the control receipt reader.
        for _ in 0..self.pressure.incoming.len() {
            if !self.has_control_slot() || self.is_closing() {
                break;
            }
            let Some((path_id, data, permit)) = self.pressure.incoming.pop_front() else {
                break;
            };
            if self.receiver_blocked(data.stream_id) {
                self.pressure.incoming.push_back((path_id, data, permit));
                continue;
            }
            // handle_stream_data reacquires only the unique subranges.
            drop(permit);
            if let Err(error) = self.handle_stream_data(path_id, data).await {
                // The receipt or local delivery that unblocked us did not
                // supply these bytes. Attribute any invalid overlap to the
                // original Path, and continue draining other held frames.
                self.handle_runtime_error(error, Some(path_id)).await?;
            }
        }
        Ok(())
    }
}
