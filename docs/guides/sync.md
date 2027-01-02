# Operate a configuration sync source

**English** | [简体中文](sync.zh-CN.md)

Use a separate device Token for each client. For self-hosting, follow the
[service setup](../../sync/README.md#service-packages) for Docker or Workers.
Keep the instance Root Token on the administration host. Obtain the HTTPS
origin, Namespace UUID and a scoped device Token through a private channel.

## Connect and review

Start the role and use its local control socket. Save just the device Token
in a private file outside configuration discovery. Replace the example UUID,
origin and path. The default direction for manual setup is manual.

```sh
source_id=673b8b39-c5a4-4e90-8175-9e3ab6b4e560
pathchordctl sync configure --source "$source_id" --origin https://sync.example.invalid --token-file /private/device-token
pathchordctl sync status --source "$source_id"
pathchordctl sync fetch --source "$source_id"
pathchordctl sync diff --source "$source_id"
```

To check automatically, add `--direction pull` or `--direction bidirectional`
when configuring a new source. Checks run at startup and every five minutes.
Override the interval with `--interval-seconds 90`. A `push` source checks access,
revocations and the manifest without fetching resource changes. Polling stages
changes for review. It does not sign, publish or approve peers. Inspect
`sync status -o json` for the polling outcome and Unix timestamps for the
last successful check and next attempt. After access loss, restore permission
and run a manual fetch on a pull-capable source.

For desktop, Android or role Web access, see
[review configuration sync](configuration.md#review-configuration-sync).
Compare fingerprints over an independent channel before approving a peer.
Treat an invitation as a secret until it expires or is redeemed. Confirm
the initial Owner and optional Recovery Key separately on each device.

Review the entire group before merging. If a dependency is missing, check
the current Token scope and local filters. Keep the prior valid graph until
validation succeeds. Check whether the role requires a restart. Commit only
the intended changes and review the destination before pushing. After an
uncertain response, check the original receipt before retrying. For a
generation conflict, fetch current state and repeat the preview.

## Bind a local proxy credential

On standalone Ingress, an incoming TransitProxy can request
`spec.credentialsRef`. Put the credential in the existing private credentials
directory. In a private JSON file named `review.json`, use the identifiers
from `sync diff`. Map each resource UUID requiring a binding to the existing
local slot name. Never include the credential value or a path.

```json
{
  "commit_id": "6d5d0fbc-fc37-45a1-b14b-2a11701f49d9",
  "group_id": "444018a0-6084-4dc6-98f4-03d9db563843",
  "credentials": {
    "4a99cf25-ba6a-4d29-98ba-1d0daba15342": "office-proxy"
  }
}
```

```sh
pathchordctl sync preview --operation review --source "$source_id" --file review.json
```

Check each host, port, protocol and TLS policy in `binding_targets`. Only
after confirming those targets, run `pathchordctl sync review` with the same
`--source` and `--file` plus `--preview-id` from the response. Repeat the review
for changes. A missing credential or an unreviewed target keeps the group
pending. Neither the slot name nor its contents are sent to the server.

## Move a Namespace

1. Pause writers and local queues. Save trust and outbox state independently.
   Record the final Epoch, Revision and verified Checkpoint. If the final head
   cannot be established, keep the source paused for recovery review.
2. Use the [complete migration procedure](../../sync/README.md#complete-migration).
   Compare the manifest digest out of band. Old subscription URLs, credentials
   and pending changes can remain in retained history. Protect the archive,
   staging storage and backups accordingly.
3. Compare the restored head and revocations before enabling writes. Keep the
   old writer offline. Reissue device Tokens and confirm the new origin,
   network mode, sharing and automation choices independently on each client.
   Review held changes against the new scope before release.

A partial export cannot fill a history gap. Keep conflicting copies for review.
See the [archive format](../../openspec/specs/sync-server/spec.md#detailed-contract)
and [recovery rules](../../openspec/specs/sync-trust/spec.md).

## Delete a Namespace

Back up retained history first. In the Root console choose Delete Namespace,
check the name, UUID and usage, then type the UUID to confirm. Close the
dialog to cancel. After a lost response retry from the same dialog. Refresh
and review again on a 412. Access stops immediately. Node reclaims records
in the background and Workers use the scheduled cleanup trigger. Keep that
trigger enabled until cleanup completes. Backups and device copies survive.
Frozen history cannot be deleted through this operation.

## Coordinate a writer handoff

For two reachable hosts supporting handoff v1, reserve the matching UUID on the empty target first. Pause clients and run from the built `sync` checkout with separate full Admin files. Use a fresh journal path for each plan.

```sh
node tools/handoff.ts "$source_id" /private/plan.json https://old.example.invalid /private/old-admin https://new.example.invalid /private/new-admin resume
```

Check the origins and history before approving each prompt. Resume with identical arguments after interruption. Replace `resume` with `abort` to cancel before activation. Keep the old writer sealed if either host is unreachable. Quarantine a lost writer and use disaster recovery if final history cannot be established. Review the new destination independently on each device.

## Share sensitive values

The server, authorized readers and retained backups can contain every value you share. Signatures do not encrypt content. In desktop Settings open Manage sync and expand Sensitive data sharing. Review the exact origin, class and direction separately on each device. On the CLI put the following example in a private `sharing.json` and set `preview_id` from the preview only after checking the warning.

```json
{"sharing":{"class":"proxy_credentials","direction":"send","enabled":true}}
```

```sh
pathchordctl sync preview --operation trust --source "$source_id" --file sharing.json
pathchordctl sync trust --source "$source_id" --file sharing.json --preview-id "$preview_id"
```

Use `receive` on the receiving device. Available classes are `proxy_credentials`, `subscription`, `headers`, `transport` and `authentication_identities`. Subscription consent covers the entire definition, including URLs. Include `"accept_sensitive": true` in both local review inputs to approve the actual group on a supported Ingress. Set `enabled` to false to stop future sharing. Rotate exposed credentials at their origin. Migration requires fresh consent.

## Review recovery on one device

Choose Review recovery for the source in desktop settings or the active Android VPN.
Check both Epochs, held deliveries, differences and denials. Defer to pause the source.
The equivalent CLI sequence uses the preview ID returned for the exact action.

```sh
pathchordctl sync recover --source "$source_id" --action inspect
pathchordctl sync recover --source "$source_id" --action defer
pathchordctl sync recover --source "$source_id" --action defer --preview-id "$preview_id"
pathchordctl sync recover --source "$source_id" --action resume
```

Use `--page 1` for the second page. To accept, preview `--action confirm`, review
the new digest, then repeat with its own `--preview-id`. Fetch a new baseline.
If verification is pending, restore the independent device anchor first.
A damaged Genesis requires its original signed bytes. For a frozen source,
enroll a fresh UUID separately. Never release old submissions by retrying them.

## Resume a large recovery

Use the full-scope Admin API to inspect `/epoch-staging` under the Namespace
before sending data. Verify the advertised format and prepare a reviewed
manifest using the [protocol](../../openspec/specs/sync-protocol/spec.md#segmented-continuation-encoding).
Reserve against the prior ETag. Save the returned staging ETag and request
IDs privately. On interruption compare every returned descriptor page to
the original plan and upload only missing segments. Stop on any mismatch.
Activate once, then verify the receipt and require each device to review
the transition. Cancel stale staging before starting over.
