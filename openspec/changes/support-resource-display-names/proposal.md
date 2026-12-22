# Resource display names

## Why

The focused form passes the visible name to the resource ID validator. Chinese names fail before a network request.

## What changes

Keep the ID stable and use a separate display name for localized names. Mask new URLs and validate form fields before submission.

## Capabilities

### Modified capabilities

- deployment — display names in focused forms, routing and advanced editing.
- ingress-control-plane — restricted display annotations for Web rules.

## Impact

The desktop UI, private editor projection, Web Console and mock change. Daemon resource grammar and node identity stay unchanged.
