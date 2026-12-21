# Spec Delta

## ADDED Requirements

### Requirement: Runtime ordinary Proxy rule views
The control plane SHALL expose each ordinary Proxy rule that does not select an Egress with a stable identifier, display name, ordered eligible members, current automatic selection, active pin if any, observed configuration generation, and redacted availability state.

#### Scenario: Group inventory
- **WHEN** an authorized client requests runtime Proxy rule selections
- **THEN** the response includes the group state and eligible member node IDs without credentials or private subscription data

#### Scenario: Empty or unavailable group
- **WHEN** a group has no eligible members or its pinned member becomes unavailable
- **THEN** the group reports the typed unavailable state and does not route new flows to the invalid pin

### Requirement: Pin and unpin ordinary Proxy rules
The control plane SHALL provide generation-checked operations to pin an ordinary Proxy group to one eligible member or clear its pin and restore automatic selection.

#### Scenario: Pin an eligible member
- **WHEN** a client with nodes:write submits a rule ID, eligible node ID, observed generation, and idempotency key
- **THEN** the service atomically records the pin, applies it to new flows matched to that group, emits an audit event, and returns the new generation

#### Scenario: Unpin a group
- **WHEN** a client with nodes:write submits a group ID with a null node ID at the observed generation
- **THEN** the service clears the override, resumes automatic selection for subsequent new flows, and leaves existing Sessions and Streams unchanged

#### Scenario: Stale or invalid pin
- **WHEN** the observed generation is stale, the rule is missing, or the node is not an eligible member
- **THEN** the operation fails with a typed conflict or eligibility error and leaves the prior runtime selection unchanged

### Requirement: Runtime override lifetime
A Proxy-rule pin SHALL affect only new flows matched to the rule, SHALL take precedence over ordinary Proxy member choice, and SHALL be cleared when the referenced rule or node is removed, administratively disabled, or no longer admitted.

#### Scenario: Existing flow during pin
- **WHEN** an operator pins a group while a matching Session or Stream is active
- **THEN** the active traffic keeps its existing assignment and only later flows use the pin

#### Scenario: Service restart
- **WHEN** the service restarts with any temporary group pin
- **THEN** the pin is discarded before new matching flows are accepted, the rule returns to automatic selection, and the cleared reason is observable to management clients

#### Scenario: Runtime invalidation before restart
- **WHEN** the pinned node is removed, administratively disabled, or no longer admitted while the service remains running
- **THEN** the pin is cleared, the rule returns to automatic selection, and the reason is observable to management clients

### Requirement: Managed adapters and accountability
Local control, the management UI data adapter, and authenticated desktop MCP SHALL use the same typed Proxy-rule list, pin, and unpin handlers with nodes:read or nodes:write authorization, generation checks, idempotency, redaction, and audit behavior.

#### Scenario: Read-only inspection
- **WHEN** a client has nodes:read but not nodes:write
- **THEN** it can inspect rule candidate membership and active pins but a pin or unpin call is denied before mutation

#### Scenario: MCP write scope
- **WHEN** an authenticated MCP client with nodes:write invokes the group pin or unpin operation
- **THEN** the call is attributed to that client and follows the same approval and recovery policy as other runtime writes

### Requirement: Established-flow path provenance
The control plane SHALL expose bounded provenance for each authorized established connection and Stream, including its Session, active Path identifiers, selected node, matched routing rule, and the rule and runtime reasons that admitted those Paths.

#### Scenario: Inspect an established flow
- **WHEN** a client with connections:read or routing:read requests an active flow
- **THEN** the response identifies the current Session and Path IDs, selected node, matched rule, selection mode, and redacted reason fields without exposing destinations or credentials

#### Scenario: Path changes during a flow
- **WHEN** a Session adds, removes, or replaces a Path while a flow remains active
- **THEN** the observation records the bounded current Path set and a timestamped transition reason, while preserving the flow's existing route assignment semantics

### Requirement: Node-group operation contract
The node-group API SHALL expose typed list, get, pin, and unpin operations with bounded payloads, generation checks, request-key idempotency, and redacted audit records.

#### Scenario: Operation and response schema
- **WHEN** a client calls `proxy_rules.runtime_list`, `proxy_rules.runtime_get`, `proxy_rules.pin`, or `proxy_rules.unpin` through local control, REST, or authorized MCP
- **THEN** pin requests contain `rule_id`, `node_id`, `observed_generation`, and `request_key`, unpin requests omit the node or set it null, and responses contain `rule_id`, `selected_node_id` or null, `selection_mode` (`automatic` or `pinned`), `generation`, and optional `cleared_reason`

#### Scenario: Group membership and replay safety
- **WHEN** a pin is requested for Direct, Egress, Transit Proxy, a disabled node, or a node outside the compiled group, or a request key is reused with a changed payload
- **THEN** the service returns a typed eligibility or conflict error without changing state, while an identical request key returns the recorded result without repeating side effects

