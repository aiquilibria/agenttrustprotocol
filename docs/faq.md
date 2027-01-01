---
title: FAQ
---

# Frequently Asked Questions

## What is ATP?

The Agent Trust Protocol is an open, transport-agnostic protocol that lets AI agents produce
cryptographically verifiable proofs of task execution. It adds an accountability layer to
multi-agent systems — enabling trust assessment, reputation scoring, and compliance verification
without exposing sensitive task content.

## Why do I need it?

Without ATP, there is no standard way to verify that an agent actually performed a task, that
the result wasn't tampered with, or which downstream agents were involved. ATP fills this gap
with a minimal, privacy-preserving mechanism that works alongside existing protocols.

## How does ATP differ from OAuth or JWT?

OAuth and JWT handle *authentication* — proving who a caller is. ATP handles *accountability* —
proving what an agent *did*. They are complementary: ATP uses API keys (which may be backed by
OAuth) for authentication, but its core value is the verifiable task execution record, not
identity.

## Is the specification stable?

The text of each version is fixed once it is published: v0.3, the current version, changes
only through a later version, listed in the [changelog](/changelog). The protocol as a whole is
published for community review and is not the work of a standards body, so later versions may
change it, and implementations should expect to track them; see
[Migrating from v0.2 to v0.3](/migrating-v0.2-to-v0.3). Earlier versions are in the
[archive](/archive).

## Who maintains ATP?

ATP is authored and maintained by the [AIquilibria team](mailto:atp@aiquilibria.com). The spec is
open for community contribution via GitHub Issues and PRs.

## How do I implement ATP?

Start with the [specification](/spec/v0.3). Any compliant implementation must support the Proof
structure (Section 5), the Exchange API (Section 12.1), and the Challenge-response protocol
(Section 12.2). For questions, reach out at [atp@aiquilibria.com](mailto:atp@aiquilibria.com).

## Which agent frameworks does ATP support?

ATP is framework-agnostic. Any framework can be made ATP-compliant by implementing the proof
generation, commit, and challenge-response requirements in Section 4.
