# Enrollment guidance

## Context

Ingress has its public device request and Session and Path observations. Only Egress can approve a request.

## Decisions

Use the current public request for one-line commands. Constrain interpolated arguments to their safe formats. Offer a target-bound command for a selected Egress. Keep the control socket optional. Never execute a copied command in the client.

Match fresh observations by canonical Egress ID and Session ID. Report observed failures separately from invitation decisions. Do not infer enrollment from missing data.

## Risks

Changing directories changes the local identity. Discard late responses. Invalidate Web controls when authorization changes. Show the Egress fingerprint separately from the device fingerprint.
