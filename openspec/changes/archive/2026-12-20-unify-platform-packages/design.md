# Platform package design

## Context

Service packages own machine state. Portable programs run directly from an
extracted directory. Both need the same compiled daemons and CLI.

## Decisions

Keep per-target role archives internal to CI and compare shared inputs before
combining them. Preserve each binary's normal filename so the desktop client can
find its companions beside itself. Ship a separate executable for each CPU
architecture to avoid shipping unused code and incompatible shared libraries.

Keep the Windows desktop installer at user integrity. Elevate only the service
component and use the existing service account and ACL preparation. The
machine service listens on the packaged pipe. A private desktop process uses
its own endpoint. A pipe access denial still prevents a competing launch.

Linux native packages share the daemon and CLI through relative links from
the GUI directory. The graphical launcher has no role in service startup.

## Risks

Portable filenames change for automated consumers. Use the role inputs
inside CI and document the new names for download clients. Maintain native
validation separately for each architecture and package manager.
