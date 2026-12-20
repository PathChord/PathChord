# Design

## Context

The desktop owns one managed resource stream per profile.

## Goals / Non-Goals

Share a draft across editors. Keep independent services outside the editor.

## Decisions

Use host parsing, revision checks, masked provider URLs, immutable service settings and explicit peer review. Validate before replacing the managed file. Restart an owned process for changes that need a fresh bind.

## Risks / Trade-offs

Restart interrupts traffic. Report recovery failures separately. Formatting normalizes comments.
