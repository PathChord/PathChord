# Unify platform packages

## Why

Choosing a separate desktop package can leave a user with only a service
installer. Portable users also need a way to obtain both daemons without
downloading two identical copies of the CLI.

## What changes

- Ship the GUI in native Windows and Linux Ingress packages. Leave Windows
  service registration opt-in and make Linux graphical libraries optional.
- Publish one portable archive per OS and architecture containing both roles.
- Discover the Windows service through its fixed pipe without opening private
  machine configuration from the desktop account.

## Capabilities

### Modified capabilities

- `deployment` covers native role selection, desktop ownership and portable archives.

## Impact

Release assembly changes for native and portable assets. Container inputs
retain per-role archives. No protocol or enrollment changes are required.
