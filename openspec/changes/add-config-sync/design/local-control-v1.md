# Local sync controls v1

Use the existing role-local v1 management envelope and error codes with
the [operation registry](client-management.md#local-operation-registry).
`pathchordctl sync <action>` maps kebab-case actions to snake case after
`sync.`. For example `initialize-signing` selects `sync.initialize_signing`.
Use the same socket, role, actor and output selection as other operations.
The caller passes `--source` with a Namespace UUID and `--file` with a JSON
object for structured arguments. Keep Token and invitation secrets in private
files or interactive inputs. The CLI has sole access to a selected OpenSSH
file or local SSH Agent. It transmits public signatures only.

| Request | Body | Success result |
| --- | --- | --- |
| status | Optional source | Source state, Epoch and local generation |
| history, diff | source | Redacted revisions and change identities |
| preview | operation and body of intended action | preview_id and reviewed impact |
| configure | settings and token | Namespace and Epoch |
| join | invitation, optional settings | Namespace and proposed baseline |
| invite | source, grant, expires_at | Single-use invitation for private local output |
| fetch, pull | source | Staged or applied counts and review state |
| commit | source, resources | Commit identity and scheduling state |
| sign | source, commit_id, keys, signatures, preview_id | Attached approval count |
| push, cancel | source, commit_id | Per-target delivery state |
| trust, review | source and reviewed decision | Local trust or review outcome |
| merge, restore, localize, link, export | source and resource selection | Workspace action or approved export |
| detach, migrate, recover | source and reviewed choices | Per-source disposition |
| initialize_signing | source, owner, recovery_key, publication, preview_id | Formal Genesis receipt |

Use the service's camelCase Settings and invitation formats inside the local
body. `sync.sign` requires both write and trust permissions. It accepts no
signing command, private key or host path. Its preview returns the exact
canonical statement. The Genesis preview returns an unsigned publication.
Include the reviewed operation parameters in execution, adding only the
preview ID and the resulting public evidence. A mutation uses one
`expected_generation` with scope `sync`. The standard response's
`observed_generation` identifies the local state for the next operation.
Recheck capabilities on retries. Bind receipts to the actor and request ID.
Never return a bearer secret from status, history, diagnostics or a replay.
