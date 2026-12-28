---
title: Changelog
---

# Changelog

## v0.3.0 — draft

Delegation and post-quantum readiness, within ATP's existing roles and records. See
[§17 of the v0.3 draft](/spec/v0.3#_17-changes-from-v0-2-1) for the full list, and
[Migrating from v0.2 to v0.3](/migrating-v0.2-to-v0.3) for what an implementer changes.

- **Constructs serve what they delegate** — a Construct acts for its principal: it signs UCAN 1.0
  delegations, one per attached server or one for all, serves those servers only to the holders
  of the resulting chains within the Task that issued them, and records every call as a Task
  committed before its response. It serves every attached server through one MCP interface, one
  endpoint per server, listing its tools under their exact names.
- **Capability within a Task** — the capability a Task's principal delegated is fixed, and no
  party in the Task widens it; an agent that delegates a subtask is that subtask's principal and
  can only narrow what it holds. Registered capabilities remain a claim about accepted work, not
  a grant.
- **Registered keys** — every system registers a post-quantum signing key, published by the
  Exchange as a did:web DID document with key history. How an Exchange controls access to these
  reads is its own matter.
- **Signed Challenges and delegated calls** — both are signed UCAN invocations; the Challenger is
  identified by its signature, not by a claimed identity. `caller_task_id` is required and, on
  signed requests, bound by the signature. An Exchange may offer protection against Challenges
  made in bad faith.
- **MCP binding and listings** — for an MCP call the signed `args` are `{name, arguments}`, so
  the tool name is signed, and delegations narrow by policy on `.name` and `.arguments`; a tool
  listing shows the tools the presented chains permit.
- **Token access and the lenient address** — the principal may give an agent that is not
  ATP-compliant a bearer token bound to the Task, whose calls are recorded like signed ones, with
  the Construct's Task standing for the agent; a
  Construct may serve token callers on a separate address that also accepts classical key
  exchange, over TLS 1.3 without early data.
- **Content parts** — UCAN, MCP, A2A, HTTP, and OAuth content inside ATP's envelope; the parts a
  Construct records for each kind of Task are specified.
- **Streamed responses** — a Construct records every message of a stream before forwarding it,
  chains forwarded messages with a running hash, and sends the final message only after the
  commit; synchronous responses remain the default.
- **One Task per request, and dependencies that mean what a Task relied on** — a Construct opens
  one Task for each request of its principal and commits it once the agent's answer is verified;
  nothing stays open between requests. Each call it serves is a Task of its own, whose context
  names the caller's Task and which the caller's Task lists among its dependencies. A request
  that continues an earlier one gives a Task that lists the earlier Task as a dependency. A
  dependency names a committed Task, with one exception: an answer whose commit cannot be read.
- **Commit before answer, and every caller's Task committed** — a system commits its Task before
  it answers (before the final message of a stream) or fails the request; a result released under
  hold and release says it is uncommitted. Any caller waits at most 300 seconds for the commit of
  an answered Task; then it records the answer as received, lists the Task with Integrity
  `compromised`, submits an assessment, and commits its own Task all the same.
- **The classification and the context are signed** — a v0.3 Proof carries `classification_hash`
  and `context_hash`, the hash of `atp_metadata.context`, whose one member `invoked_by` names the
  Task within which the request it executes was made (empty when nothing invoked it); `proof_hash`
  ends with both, so the system commit signature and the Exchange countersignature cover them.
  `spec_version` selects the formula; v0.2.1 Proofs keep theirs. Records made under earlier
  drafts of v0.3 do not verify.
- **The omission check, for every server** — any system that served a request within a caller's
  Task may check that the caller's commitment lists its Task, and a Construct must for the calls
  it serves; a finding is backed by the signed request and filed by the Task the server recorded
  for the call. The check establishes that a caller's commitment accounts for what it relied on;
  a call is tied to the Task that made it by its own context.
- **Evidence restarts retention** — a system that files an assessment citing one of its Proofs as
  evidence retains that Proof for its registered `proof_ttl_seconds` from the time the Exchange
  recorded the assessment, so a finding filed when a retention window ends can still be
  challenged; challengers compute the window from the later of the commitment's timestamp and
  that time, both held by the Exchange.
- **Evidence kept until the omission check is settled** — the Proof of a Task recorded for a call
  is retained until the caller's Task is committed and checked or, while it is not, until the end
  of the caller's retention window (its registered `proof_ttl_seconds`, which may be longer than
  the server's), so the finding then due is filed with its evidence present. A caller window that
  cannot be read is never counted; the Proof is then kept for the server's own window only. Calls
  made with a token are unaffected.
- **Challenging the evidence of a finding** — a challenger that reached a Task through a finding
  counts the finding's `recorded_at` in the Task's retention window and checks the Proof against
  its `evidence_hash`; without such a finding it counts the commitment alone, which never calls a
  Proof unproducible too early.
- **Silence counts only after persistence** — for every Challenge, `-32001` or `-32002` inside the
  retention window is decisive at once, but no answer counts as failing to produce the Proof only
  after the challenger has retried for a bounded period (300 seconds by default, never more, the
  bound used for a missing commit) with at least three freshly signed attempts, all inside the
  window. One unanswered attempt establishes nothing; denials, a refused transport, and a canceled
  Challenge are undetermined. A challenger records the finding only once it is established and
  need not hold its commit or its principal's answer meanwhile.
- **A restarted local server** — a Construct's Task for a call to a local server may carry
  `outcome.process` when the server's process was restarted before the call.
- **What the context and its checks say exactly** — `invoked_by` is complete or absent, its
  `system_uri` is the caller's System URI as its Exchange assigns it and is compared by the DID it
  names; an answer recorded as received goes in `outcome.received`; a Task for a call made with a
  token is recognized from its Proof; the Task's context (§5.1) is not the request's context (§7.2). An
  Exchange may keep serving records accepted under an earlier draft, marked as such, and accepts
  no new commit under an earlier formula.
- **Commitments readable by their parties** — a commitment is readable by the system that
  committed it, the systems it names in its dependencies or context, and the systems whose
  commitments name it; how an Exchange controls wider access is its own matter.
- **Signed assessments** — `POST /assess` carries the assessor's signature, and reads return the
  signed request, so a verdict is attributable without relying on the Exchange.
- **Canonical JSON refuses what does not reproduce** — duplicate member names, unpaired
  surrogates, and integers beyond 2^53 − 1.
- **Post-quantum throughout** — ML-DSA for every signature, including the Exchange
  countersignature; TLS 1.3 with ML-KEM key exchange on every connection; algorithm identifiers
  on every hash and signature; SHA-256 for content hashes. Classical signatures are not used.
- **Ontology v0.3.0** — adds `tool-use`, the class of the Tasks a Construct records for calls unless a
  more specific identifier applies ([ontology v0.3.0](/ontology/v0.3.0), §6.2).
- **Cedar policy profile (optional)** — a delegation may reference a Cedar policy set that the
  Construct evaluates at each use alongside the UCAN policy, recorded and recomputable on
  Challenge (§15.4).
- **Test vectors** — keys, registration, key changes, commit and countersignatures, DID documents,
  signed assessments, `proof_hash` with `classification_hash` and `context_hash`, and the UCAN delegation chain of
  Appendix A with negative cases, in `test-vectors/vectors_v0.3.0.json` and
  `test-vectors/vectors_v0.3.0_exchange.json`, with the scripts that generate them.

## v0.2.1 — December 2026

A clarification release: it pins what v0.2.0 left to implementations, so that independent
Exchanges and SDKs interoperate byte for byte. No message gains or loses a field.

- **Canonical JSON is RFC 8785 (JCS)** — key order, string escaping, and number form are now
  fully specified (§5.3). For ASCII content without fractional numbers the output is unchanged;
  content with non-ASCII characters, `<`, `>`, `&`, or numbers such as `1.0` now hashes the same
  in every language.
- **Canonical timestamp form** — UTC, `Z`, at most microseconds, trailing zeros stripped,
  everywhere a timestamp appears (§5.3).
- **Commit request** — the `POST /commit` envelope (`system_id`, `task_id`, `proof`,
  `proof_hash`) and the `proof_hash` formula are specified (§5.5).
- **Countersignature** — the signed message, the `cataloged_at` form, and the signature and key
  encodings are pinned, so any party can verify a stored receipt; a commit that cannot be
  countersigned is not accepted (§11.4).
- **Commit acceptance** — the Exchange's checks at commit are listed in one place, including one
  immutable commit per (system, task), version 4 task identifiers, a closed set of dependency
  members, and a bound on future-dated timestamps (§11.5).
- **Classification** — required in every Proof, with O\*NET element identifiers for work
  activities; the §5.1 example is corrected (§6.1).
- **Embedded evaluations** — self-assessments on Quality and Compliance inside dependency
  entries are not recorded, as for the Assessment API (§11.5).
- **Recorded objects are hashed as recorded** — `invocation` and `outcome` list their required
  members and may carry more; verifiers hash what they receive and never normalize or
  reconstruct (§5.1). Dependency entries remain a closed set (§8.4).
- **One proof shape** — the Challenge result is the full Proof of §5.1; the response context
  carries the recorded `outcome`, which inline verification hashes (§7.3, §8.2, §12.2).
- **Challenge errors** — `-32004` (unrecognized Exchange) and `-32005` (validation unavailable);
  expired and never-existing Proofs are distinguished after deletion; a target that cannot
  produce a Proof within its committed retention window may be assessed as compromised (§12.2).
- **Failed Tasks and retention** — the `outcome` of a failed Task (`status`, `error.code`,
  `error.message`); `expires_at` governs retention, and a system retains Proofs at least for its
  registered `proof_ttl_seconds` (§5.1); stored Proofs are returned exactly as recorded (§12.2).
- **One `proof_hash` formula** — earlier formulas without `dependencies_hash` are retired (§5.5).
- **Ontology v0.2.1** — adds the `unclassified` extension: an honest absence of classification,
  kept in a class of its own for reputation and excluded from discovery; the only identifier an
  SDK may use as a default ([ontology v0.2.1](/ontology/v0.2.1), §6.2).
- **Test vectors** — canonical JSON, timestamps, `proof_hash`, and countersignature vectors in
  `test-vectors/vectors_v0.2.1.json`, with the script that generates them.

## v0.2.0 — August 2026

Protocol upgrades proven out by the reference implementation, now standardized. An official
**Python SDK** implementing v0.2.0 is available at
[github.com/aiquilibria/atp-python](https://github.com/aiquilibria/atp-python), with runnable
examples at [github.com/aiquilibria/atp-examples](https://github.com/aiquilibria/atp-examples).

**Protocol upgrades**

- **Challenger identity replaces API keys in Challenges** — API keys now authenticate systems to
  the Exchange only and are never transmitted agent-to-agent. Challenge requests carry a
  registered challenger identity that the target validates against the Exchange (§10, §12.2).
  This removes credential circulation between agents, the largest attack surface of the v0.1
  challenge design.
- **Exchange Assessment API (REQUIRED)** — Quality and Compliance verdicts are now delivered to
  the Exchange directly via `POST /assess`, in addition to the protocol-native record embedded in
  the assessor's own Proof (§9.3). Self-assessment on these dimensions is rejected.
- **Commit countersignature** — every accepted commit is countersigned by the Exchange (Ed25519
  RECOMMENDED), giving agents an independently verifiable receipt; verification key served at
  `GET /exchange/public-key` (§11.4).
- **Richer registration** — registrations now carry the system's challenge endpoint `url`
  (solving challenge-endpoint discovery), `proof_ttl_seconds`, and optional `extensions` (§4.5).
- **Challenge response as implemented** — the authorized response returns the full Proof record;
  denials are JSON-RPC errors with defined codes (§12.2).
- **`atp_metadata` request/response context** — the v0.1 `atp_payload` object is renamed so ATP
  context travels under one namespace across requests, responses, and Proofs; adds optional
  `caller_task_id` and per-dependency `challenge_url` (§7.2–7.3).
- **Framework bindings** — standardized A2A agent-card extension
  (`https://agenttrustprotocol.org/a2a/v0.2`) and the MCP `_atp_task_id` response-metadata
  convention (§7.4).
- **Precise canonicalization** — RFC 3339 timestamp form and omit-empty rules pinned for
  cross-language hash reproducibility (§5.3).
- **Hosted ontology** — the capability registry is published at its canonical versioned URI,
  [agenttrustprotocol.org/ontology/v0.2.0](/ontology/v0.2.0).
- Endpoint table updated (base-path prefixes, commit/assessment/public-key routes) (§12.1).

**Python SDK support matrix** — the core protocol (registration, proof lifecycle, commit,
challenge–response on both sides, integrity verification, assessments) is fully supported.
Framework adapters (MCP, A2A, LangChain) are implemented and demonstrated, with public release
to follow; the SDK's `FrameworkAdapter` extension point makes additional adapters
straightforward to build. Response-context emission (§7.3) is on the SDK roadmap.


## v0.1.0 — February 2026

Initial draft release of the Agent Trust Protocol specification.

- Core Proof structure defined (full Proof + Proof Sketch)
- ATP Exchange API specified (register, commit, query)
- Challenge-response protocol specified (JSON-RPC 2.0 `atp.challenge`)
- Task Classification Ontology defined (O*NET + HuggingFace + ATP Extensions)
- Multi-dimensional trust model defined (Integrity, Quality, Compliance)
- Dependency disclosure and AI-BOM reconstruction specified
- Security considerations documented
