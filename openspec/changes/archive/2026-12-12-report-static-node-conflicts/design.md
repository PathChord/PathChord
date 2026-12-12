# Source-level conflict observations

## Context

A node observation belongs to a single ID. Attaching a conflicting import's diagnostic there would overwrite the declared node's health.

## Decision

Count non-draining nodes by source during inventory synchronization. Classify collisions against the same declared policy that owns node metadata. Keep the count bounded and omit imported endpoint details.

## Trade-offs

The count indicates the reason and scope of rejection without exposing rejected names or credentials.
