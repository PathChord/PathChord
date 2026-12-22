# Desktop resource and certificate handling

## Context

Desktop Ingress uses a private data directory and owns its local child. The desktop MCP endpoint has separate TLS credentials.

## Decisions

Read node ownership from the bounded inventory using canonical IDs. Show partial or unavailable results explicitly. Let Ingress own cache publication and receipt checks. Expose only file timestamps to the UI. Preserve explicit cache settings.

Open the shared editor on the rules view. Keep advanced YAML available and prompt before discarding edited drafts.

Generate a one-year IP certificate in the native host on explicit request or first remote start. Create both files exclusively. Re-encode the parsed public leaf for export and use the active certificate while listening. Keep independent service provisioning explicit.

## Risks

Changing IP addresses can require certificate replacement. Preserve existing files on mismatch and require independent client verification.
