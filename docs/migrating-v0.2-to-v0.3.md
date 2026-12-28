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
system's DID document, key history, and metadata from the Exchange, which may require its
credential (your API key) for them (§4.6).

**Signed commits.** A commit carries `system_signature`, the system's signature over
`"atp-commit|" + proof_hash` with a registered key (§11.6).

**The new `proof_hash`.** A v0.3 Proof records `spec_version` `0.3.0`, carries
`classification_hash` (the hash of `atp_metadata.classification`) and `context_hash` (the hash of
`atp_metadata.context`) in `cryptography`, and its `proof_hash` ends with `classification_hash`
and then `context_hash`. `spec_version` alone selects the formula: one that begins with `0.3.`
selects the formula with both, one that begins with `0.2.` the v0.2.1 formula, and a verifier
never tries the other. The members of the classification and of the context form closed sets
(§5.1, §5.5, §6.1, §9.2).

**Context.** Every v0.3 Proof carries `atp_metadata.context`. When the Task executes a request
made within another Task, its one member `invoked_by` names that Task: the request's
`caller_task_id` and the caller's System URI (from the signed invocation's `iss`, or the
request's `requester_system_uri` when it is unsigned); otherwise the context is `{}`. The
invocation records what identified the caller, and a Challenger checks the context against it.
A context may name a Task not yet committed (§5.1, §9.2). A context is `{}` or carries a
complete `invoked_by`; compare its `system_uri` with a System URI by the DID each names, not as
strings (§5.1). This Task's context is not the request's context of §7.2, which keeps its name
and its role of passing dependencies.

**Earlier drafts of v0.3.** Records made under earlier drafts of v0.3, whose `proof_hash` ends at
`classification_hash`, do not verify under this draft. An Exchange may keep serving the records
it accepted under an earlier draft, marked as such, and accepts no new commit under an earlier
formula (§5.5, §17).

**Canonical JSON.** Refuse, and hash or sign nothing derived from, JSON texts with duplicate
member names, unpaired surrogates, or integers beyond 2^53 − 1 (§5.3).

**Answers whose commit cannot be read.** A caller that has received a complete answer and cannot
read the commit of the Task it names waits at most 300 seconds, then records the answer as
received (in `outcome.received`, `[{system_uri, task_id, answer}]`), lists the Task with
Integrity `compromised`, submits an assessment, and commits its own Task (§8.2). Dependencies otherwise name only committed Tasks (§8.4).

**Evidence restarts retention.** When you file an assessment with an `assessor_task_id` naming one
of your Tasks and an `evidence_hash` (an omission finding, §9.5, or a finding on an answer whose
commit cannot be read, §8.2), keep that Task's Proof at least `proof_ttl_seconds` from the
assessment's `recorded_at`, which `POST /assess` returns, and answer Challenges for it until then;
`-32002` only after. Do not rewrite the stored Proof: keep the later end of retention beside it.
File a finding that becomes due at the end of a retention window before you delete the Proof
that backs it. Challengers compute a Task's window from the later of its commitment's `timestamp`
and the latest such `recorded_at` (§5.1, §12.2).

**Keep the evidence until the omission check is settled.** Keep the Proof of each Task you recorded
for a call made within a caller's Task until the caller's Task is committed and you have checked
it, or, while it is not committed, until the end of the caller's retention window (the
`proof_ttl_seconds` of the caller's system record after the call), which can be later than your
own; you may keep it in steps, each until your next run of the check. When the caller's
`proof_ttl_seconds` cannot be read, never count its window: keep the Proof for your own window
only, read the record again on each check, and end the check of an uncommitted caller Task
without a finding when your window ends. Calls made with a token are not checked and need nothing
more (§9.5).

**Challenging the evidence of a finding.** When you reach a Task through a finding (you hold the
assessment: assessor system, `assessor_task_id`, `evidence_hash`, `recorded_at`), count its
`recorded_at` in the Task's retention window and check that the Proof you receive hashes to the
`evidence_hash`. Without such an assessment, count the commitment alone (§12.2).

**Silence on a Challenge.** For any Challenge, take `-32001` or `-32002` inside the Task's
retention window as a Proof the target cannot produce, at once and without retrying. Do not take a
single unanswered Challenge as one: retry for a bounded period, by default 300 seconds from your
first attempt and never more than 300, with at least three attempts (the first, one between, and
the last at the end of the period; no two consecutive attempts more than half the period apart;
backing off, for example at 0, 50, 150, and 300 seconds), each a freshly signed Challenge. Count the silence only when no
attempt was answered and all of them fell inside the window. Treat `-32003` to `-32007`, a
transport your own policy refused, and a Challenge you canceled as undetermined. Record
`compromised` only after the decisive answer or the last attempt, keep the times of your attempts
as your evidence, keep that record across a restart so that you resume rather than restart the
period, and do not hold your commit or your principal's answer for it: record the outcome as a
signed assessment if you have committed meanwhile (§12.2).

**Reading commitments.** A commitment is readable by the parties to it: the system that committed
it, the systems it names in its dependencies or context, and the systems whose commitments name
it. How an Exchange controls wider access is its own matter (§5.2, §12.1).

**Signed requests and Challenges.** A Challenge is a signed UCAN 1.0 invocation in
`params.atp_invocation`, with `cmd` `/atp/challenge`, `sub` the target, no delegations, and
`args` exactly `{"task_id": …}`. A target verifies it with the checks of §7.5 before it looks up
the Proof and takes the Challenger's identity from `iss`, never from the `challenger` object,
which is now informational. Requests made within a Task carry `caller_task_id`, inside the
signed payload when the request is signed. Refusals use `-32006` and `-32007` (§7.2, §7.5, §10,
§12.2).

**Countersignatures and assessments.** The Exchange countersigns with ML-DSA-65; verify receipts
with the keys at `GET /exchange/keys` (a JWK Set), which replaces `GET /exchange/public-key`
and may, like the other key reads, need your Exchange credential (§11.4). Assessments submitted with `POST /assess` carry the assessor's signature (§9.3).

**Transport.** Every connection uses TLS 1.3 with the X25519MLKEM768 key exchange; check that the
platform's cryptographic policy does not remove ML-KEM (§7.7).

**Bindings.** A2A agents advertise the extension URI `https://agenttrustprotocol.org/a2a/v0.3`
with the added param `did`; responses carry their context under `_meta["atp/response"]` (MCP) or
`metadata["atp/response"]` (A2A) (§7.4, §7.5).

## What a system that receives delegations changes

**UCAN delegations.** A system that receives UCAN delegations verifies each chain on receipt
(§9.4). It calls a Construct's servers with signed requests: for MCP, `cmd` is the server's
command and `args` is `{"name": …, "arguments": …}` (§7.5). It may delegate onward only what it
holds, narrowed or equal, never wider (§7.6), and lists the Tasks the Construct recorded for its calls
among its Proof's dependencies (§8.5); a Construct checks that it does, and any system that served
a request within its Task may (§9.5).

## What a Construct changes

**Constructs.** A Construct acts for its principal. One that signs UCAN delegations or issues
tokens generates, commits, and stores Proofs and answers Challenges as a Toolbox does; opens one
Task for each request of its principal and commits it, listing the agent's Task, once the agent's
answer is verified; serves each attached server through its MCP endpoint only to holders of valid
chains or tokens, while that Task is open; records each call as a Task whose context names the
caller's Task, with no dependency on its own Task or on earlier calls, and commits it before it
returns the response; for an agent with token access, lets its own Task stand for the agent,
naming it in the context of each call's Task and listing those Tasks; records streams completely;
and runs the omission check (§4.3, §4.4, §7.8, §8.5, §9.5). A Task it records for a call to a
local server may carry `outcome.process` when the server's process was restarted before the call
(§5.6). It
classifies the Tasks it records for calls with `tool-use` unless a more specific identifier applies (§6.2,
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
