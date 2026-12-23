---
title: Migrating from v0.2 to v0.3
outline: deep
---

# Migrating from v0.2 to v0.3

This page lists what an implementation of ATP v0.2.1 changes to implement the
[v0.3 draft](/spec/v0.3), and what stays valid. Section numbers refer to the v0.3 draft;
[§17](/spec/v0.3#_17-changes-from-v0-2-1) lists every change.

## What every system changes

**Keys.** Every registered system holds a post-quantum signing key (ML-DSA-65 is RECOMMENDED)
whose private key never leaves its control. A first registration carries `keys` and a
`key_proof`, a signature by each key over `"atp-key-proof|"` followed by the canonical JSON of
the request without `key_proof`. The Exchange publishes the keys in a did:web DID document with
key history; keys change through `POST /systems/{id}/keys` (§4.5, §4.6). A verifier reads a
system's DID document, key history, and metadata with its Exchange credential (its API key): in
v0.3 the Exchange serves them only to its authenticated participants (§4.6).

**Signed commits.** A commit carries `system_signature`, the system's signature over
`"atp-commit|" + proof_hash` with a registered key (§11.6).

**The new `proof_hash`.** A v0.3 Proof records `spec_version` `0.3.0`, carries
`classification_hash` (the hash of `atp_metadata.classification`) in `cryptography`, and its
`proof_hash` ends with `classification_hash`. `spec_version` alone selects the formula: one that
begins with `0.3.` selects the formula with `classification_hash`, one that begins with `0.2.`
the v0.2.1 formula, and a verifier never tries the other. The classification's members form a
closed set (§5.1, §5.5, §6.1, §9.2).

**Canonical JSON.** Refuse, and hash or sign nothing derived from, JSON texts with duplicate
member names, unpaired surrogates, or integers beyond 2^53 − 1 (§5.3).

**Signed requests and Challenges.** A Challenge is a signed UCAN 1.0 invocation in
`params.atp_invocation`, with `cmd` `/atp/challenge`, `sub` the target, no delegations, and
`args` exactly `{"task_id": …}`. A target verifies it with the checks of §7.5 before it looks up
the Proof and takes the Challenger's identity from `iss`, never from the `challenger` object,
which is now informational. Requests made within a Task carry `caller_task_id`, inside the
signed payload when the request is signed. Refusals use `-32006` and `-32007` (§7.2, §7.5, §10,
§12.2).

**Countersignatures and assessments.** The Exchange countersigns with ML-DSA-65; verify receipts
with the keys at `GET /exchange/keys` (a JWK Set), which replaces `GET /exchange/public-key`
and, like every read of the Exchange's API in v0.3, needs your Exchange credential (§11.4). Assessments submitted with `POST /assess` carry the assessor's signature (§9.3).

**Transport.** Every connection uses TLS 1.3 with the X25519MLKEM768 key exchange; check that the
platform's cryptographic policy does not remove ML-KEM (§7.7).

**Bindings.** A2A agents advertise the extension URI `https://agenttrustprotocol.org/a2a/v0.3`
with the added param `did`; responses carry their context under `_meta["atp/response"]` (MCP) or
`metadata["atp/response"]` (A2A) (§7.4, §7.5).

## What a system that receives delegations changes

**UCAN delegations.** A system that receives UCAN delegations verifies each chain on receipt
(§9.4). It calls a Construct's servers with signed requests: for MCP, `cmd` is the server's
command and `args` is `{"name": …, "arguments": …}` (§7.5). It may delegate onward only what it
holds, narrowed or equal, never wider (§7.6), and lists the use Tasks its calls caused among its
Proof's dependencies (§8.5); a Construct checks that it does (§9.5).

## What a Construct changes

**Constructs.** A Construct acts for its principal. One that signs UCAN delegations or issues
tokens generates, commits, and stores Proofs and answers Challenges as a Toolbox does; serves each
attached server through its MCP endpoint only to holders of valid chains or tokens, within the
open Task; records and commits every use before it returns the response; keeps the chain of uses;
records streams completely; and runs the omission check (§4.3, §4.4, §7.8, §8.5, §9.5). It
classifies the uses it records with `tool-use` unless a more specific identifier applies (§6.2,
ontology v0.3.0).

## What stays valid

- **v0.2 commitments for content.** Proofs and Proof Sketches committed under v0.2.1 remain
  valid under the v0.2.1 `proof_hash` formula, which their `spec_version` selects. Content hashes
  are SHA-256 in both versions, so the commitments keep their evidential value for content
  (§5.5, §13.3).
- **What does not carry over.** The Ed25519 countersignatures of v0.2 do not carry over to v0.3
  (§13.3), and the classification of a v0.2.1 Proof is covered by no hash or signature: a reader
  does not treat it as attested by the committing system (§5.5).
- **Ontology.** Ontology URIs v0.2.0 and v0.2.1 remain accepted, alongside v0.3.0 (§6.2).
