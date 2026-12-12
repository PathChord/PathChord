//! Deterministic link model exercising the production scheduler. The single
//! and standby cases are experimental controls, not user-facing policies.
//! Run with cargo test -p pathchord-e2e --test scheduler_baseline -- --nocapture.

use pathchord_core::{PathId, SessionId};
use pathchord_path::{
    MultipathConfig, MultipathPathObservation, MultipathSession, ScheduleDirection,
};

const FRAME: usize = 16 * 1024;
const COUNT: usize = 1024;
const WINDOW: usize = 4 * 1024 * 1024 / FRAME;
const FIRST: PathId = PathId::new(1);
const SECOND: PathId = PathId::new(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Single,
    Standby,
    Aggregate,
}

#[derive(Debug)]
struct Sample {
    // Time of final ordered byte, including serialization and propagation.
    elapsed_us: u64,
    p99_reorder_us: u64,
    uses: [usize; 2],
}

fn transfer(mode: Mode, rtt_ms: [u64; 2], shared_queue: bool) -> Sample {
    let mut session = MultipathSession::new(SessionId::new(1), MultipathConfig::default()).unwrap();
    for (i, id) in [FIRST, SECOND].into_iter().enumerate() {
        if mode == Mode::Single && i == 1 {
            break;
        }
        session
            .add_path(
                id,
                MultipathPathObservation {
                    effective_capacity_bps: 100_000_000,
                    rtt_ms: rtt_ms[i],
                    ..Default::default()
                },
            )
            .unwrap();
    }
    let mut free_us = [0_u64; 2];
    let mut uses = [0; 2];
    let mut delivered = 0;
    let mut reorder = Vec::with_capacity(COUNT);
    let mut credit = [0; WINDOW];
    // Limit unique in-flight bytes. Model an ordered cumulative window
    // update returning via the primary route after local contiguous delivery.
    for frame in 0..COUNT {
        // Switch once at the serialization boundary. Standby must not get
        // two links worth of queue capacity during the handoff.
        if mode == Mode::Standby && frame == COUNT / 2 {
            free_us[1] = free_us[0];
        }
        let index = match mode {
            Mode::Standby => usize::from(frame >= COUNT / 2),
            _ => {
                let choice = session
                    .schedule(ScheduleDirection::Upstream, FRAME)
                    .unwrap();
                usize::from(choice.path_id == SECOND)
            }
        };
        uses[index] += 1;
        let queue = if shared_queue { 0 } else { index };
        let start = free_us[queue].max(credit[frame % WINDOW]);
        free_us[queue] = start + (FRAME as u64 * 8).div_ceil(100);
        let arrival = free_us[queue] + rtt_ms[index] * 500;
        delivered = delivered.max(arrival);
        reorder.push(delivered - arrival);
        credit[frame % WINDOW] = delivered + rtt_ms[0] * 500;
    }
    reorder.sort_unstable();
    Sample {
        elapsed_us: delivered,
        p99_reorder_us: reorder[(COUNT * 99).div_ceil(100) - 1],
        uses,
    }
}

#[test]
fn compares_independent_shared_and_asymmetric_paths() {
    for (rtt_ms, shared) in [([20, 20], false), ([20, 20], true), ([20, 180], false)] {
        let [single, standby, aggregate] = [Mode::Single, Mode::Standby, Mode::Aggregate].map(|mode| {
            let sample = transfer(mode, rtt_ms, shared);
            let mbps = (COUNT * FRAME * 8) as f64 / sample.elapsed_us as f64;
            println!("{mode:?} rtt_ms={rtt_ms:?} shared={shared} goodput_mbps={mbps:.2} p99_reorder_us={} allocations={:?}", sample.p99_reorder_us, sample.uses);
            sample
        });
        assert_eq!(single.uses, [COUNT, 0]);
        assert_eq!(standby.uses, [COUNT / 2, COUNT / 2]);
        assert!(standby.elapsed_us >= single.elapsed_us);
        if shared {
            assert_eq!(aggregate.elapsed_us, single.elapsed_us);
        } else if rtt_ms[0] == rtt_ms[1] {
            assert_eq!(aggregate.uses, [COUNT / 2, COUNT / 2]);
            assert!(aggregate.elapsed_us < standby.elapsed_us);
            assert_eq!(aggregate.p99_reorder_us, 0);
        } else {
            assert!(aggregate.uses[0] > aggregate.uses[1]);
        }
    }
}
