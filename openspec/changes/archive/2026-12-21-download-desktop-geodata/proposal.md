# Download desktop geodata

## Why

Desktop users currently have to locate and download V2Fly files outside the editor.

## What changes

Offer GitHub and CDN sources alongside local imports in the desktop profile and routing editors. Keep the downloaded copy private to the profile and apply the usual draft review.

## Capabilities

### New capabilities

None.

### Modified capabilities

- `deployment` adds an explicit desktop download operation.

## Impact

The desktop native bridge fetches public HTTPS files on request. The Ingress configuration schema and runtime continue to use local paths.
