"""Generate the ATP v0.3.0 (draft) Exchange test vectors (vectors_v0.3.0_exchange.json).

Covers the Exchange side of v0.3: the ML-DSA-65 commit countersignature and the
keys published at GET /exchange/keys (§11.4), the system commit signature (§11.6),
registration keys with key_proof (§4.5), and did:web identifiers and DID documents
(§4.6), key changes with POST /systems/{id}/keys (§4.6), signed assessments with
POST /assess (§9.3), and the v0.3 proof_hash with classification_hash and
context_hash, the selection of the formula by spec_version, and the integrity check of
a Proof against its sketch, the context included (§5.1, §5.3, §5.5, §9.2, §11.5). Keys come from fixed FIPS 204 seeds; signatures use deterministic ML-DSA
(FIPS 204 with rnd = 32 zero bytes) and an empty context string, so they
reproduce byte for byte. Exchanges and systems MAY sign hedged; verifiers only
verify.

Run with: uv run --with dilithium-py --with rfc8785 test-vectors/generate_v0.3.0_exchange.py
"""
import base64
import hashlib
import json
import pathlib
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

import rfc8785
from dilithium_py.ml_dsa import ML_DSA_65


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def canonical_timestamp(s: str) -> str:
    """RFC 3339 → UTC, Z, microseconds at most, trailing zeros stripped (spec §5.3)."""
    m = re.match(r"^(.*?)(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$", s)
    head, digits, zone = m.group(1), m.group(2) or "", m.group(3)
    s = head + ("." + digits[:6].ljust(6, "0") if digits else "") + zone
    dt = datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    out = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if dt.microsecond:
        out += "." + f"{dt.microsecond:06d}".rstrip("0")
    return out + "Z"


def proof_hash_message(system_uri, task_id, inv, out, deps, ts, classification=None, context=None) -> str:
    """The message of §5.5: v0.3 when classification and context (their hashes) are given,
    else v0.2.1. v0.3 terms end with classification_hash, then context_hash."""
    terms = [system_uri, task_id, inv, out, deps, canonical_timestamp(ts)]
    if classification is not None:
        assert context is not None, "a v0.3 message has both classification_hash and context_hash"
        terms += [classification, context]
    return "|".join(terms)


def earlier_draft_message(system_uri, task_id, inv, out, deps, ts, classification) -> str:
    """The retired message of earlier drafts of v0.3, which ends at classification_hash."""
    return "|".join([system_uri, task_id, inv, out, deps, canonical_timestamp(ts), classification])


def proof_hash(system_uri, task_id, inv, out, deps, ts, classification=None, context=None) -> str:
    msg = proof_hash_message(system_uri, task_id, inv, out, deps, ts, classification, context)
    return hashlib.sha256(msg.encode("utf-8")).hexdigest()


def canonical_hash(value) -> str:
    """"sha256:" + hex of SHA-256 of the RFC 8785 canonical JSON of value (§5.3)."""
    return "sha256:" + hashlib.sha256(rfc8785.dumps(value)).hexdigest()


def formula_of(spec_version):
    """The proof_hash formula a sketch's spec_version selects (§5.5), or None."""
    if isinstance(spec_version, str) and spec_version.startswith("0.3."):
        return "v0.3"
    if isinstance(spec_version, str) and spec_version.startswith("0.2."):
        return "v0.2.1"
    return None


def keypair(seed: bytes):
    pk, sk = ML_DSA_65.key_derive(seed)
    return pk, sk


def sign(sk: bytes, msg: bytes) -> bytes:
    return ML_DSA_65.sign(sk, msg, deterministic=True)


def jwk(pk: bytes, kid=None) -> dict:
    k = {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64url(pk)}
    if kid:
        k["kid"] = kid
    return k


def did_from_uri(uri: str) -> str:
    """did:web: host (port as %3A) and path segments joined by ':' (spec §4.6)."""
    u = urlsplit(uri)
    parts = [u.netloc.lower().replace(":", "%3A")]
    parts += [seg.replace(":", "%3A") for seg in u.path.strip("/").split("/") if seg]
    return "did:web:" + ":".join(parts)


def did_document_url(did: str) -> str:
    parts = did[len("did:web:"):].split(":")
    host = parts[0].replace("%3A", ":")
    path = "/" + "/".join(parts[1:]) if len(parts) > 1 else "/.well-known"
    return "https://" + host + path + "/did.json"


def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body


def pkcs8_seed_pem(seed: bytes) -> str:
    """PKCS #8 PrivateKeyInfo for ML-DSA-65 in the RFC 9881 seed form."""
    oid = bytes.fromhex("0609608648016503040312")  # 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65)
    inner = tlv(0x80, seed)  # seed [0] IMPLICIT OCTET STRING
    der = tlv(0x30, tlv(0x02, b"\x00") + tlv(0x30, oid) + tlv(0x04, inner))
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"


EXCHANGE = "https://exchange.example.com"
SYSTEM_ID = "a1b2b3"
SYSTEM_URI = f"{EXCHANGE}/systems/{SYSTEM_ID}"
SYSTEM_DID = did_from_uri(SYSTEM_URI)

INV = "sha256:" + hashlib.sha256(b"invocation").hexdigest()
OUT = "sha256:" + hashlib.sha256(b"outcome").hexdigest()
DEPS_EMPTY = "sha256:" + hashlib.sha256(b"[]").hexdigest()
TASK_ID = "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a"
TIMESTAMP = "2026-12-07T10:30:00.123Z"
ONTOLOGY_URI = "https://agenttrustprotocol.org/ontology/v0.2.1"
# The classification of the §5.1 example.
CLASSIFICATION = {
    "description": "Free-form task description",
    "ontology": {
        "ontology_version": "0.2.1",
        "ontology_uri": ONTOLOGY_URI,
        "occupation": "29-1141.00",
        "work_activities": ["4.A.4.a.5"],
        "capabilities": ["document-question-answering"],
    },
}
CLASSIFICATION_HASH = canonical_hash(CLASSIFICATION)
# The context of the §5.1 example: the Task was invoked within Task 4a7d1c2e-… of system xyz.
CALLER_URI = f"{EXCHANGE}/systems/xyz"
CALLER_TASK_ID = "4a7d1c2e-8b3f-4e6a-9c5d-2f1e0b9a8c7d"
CONTEXT = {"invoked_by": {"system_uri": CALLER_URI, "task_id": CALLER_TASK_ID}}
CONTEXT_HASH = canonical_hash(CONTEXT)
EMPTY_CONTEXT = {}
# The proof_hash every signature below covers: a v0.3 Proof Sketch (§5.5).
PROOF_HASH = proof_hash(SYSTEM_URI, TASK_ID, INV, OUT, DEPS_EMPTY, TIMESTAMP, CLASSIFICATION_HASH, CONTEXT_HASH)


# ── proof_hash, classification_hash, and context_hash (§5.1, §5.3, §5.5, §9.2, §11.5) ─
DEFAULT = object()


def sketch(classification, *, spec_version="0.3.0", inv=INV, out=OUT, dependencies=(), timestamp=TIMESTAMP,
           classification_hash=True, context=DEFAULT, context_hash=True, system_uri=SYSTEM_URI,
           task_id=TASK_ID, system_type="agent") -> dict:
    """A Proof Sketch (§5.2). classification_hash and context_hash: True computes it, None omits it,
    a string sets it. context: by default CONTEXT in a v0.3 sketch and absent in a v0.2.1 one;
    None omits it."""
    v021 = formula_of(spec_version) == "v0.2.1"
    if context is DEFAULT:
        context = None if v021 else CONTEXT
    if v021 and context is None and context_hash is True:
        context_hash = None
    meta = {"spec_version": spec_version, "spec_uri": "https://agenttrustprotocol.org/spec/" + ("v0.2" if v021 else "v0.3"),
            "system_uri": system_uri, "system_type": system_type, "task_id": task_id,
            "classification": classification}
    if context is not None:
        meta["context"] = context
    if spec_version is None:
        del meta["spec_version"], meta["spec_uri"]
    crypto = {"algorithm": "SHA-256", "invocation_hash": inv, "outcome_hash": out,
              "dependencies_hash": canonical_hash(list(dependencies))}
    if classification_hash is True:
        crypto["classification_hash"] = canonical_hash(classification)
    elif classification_hash is not None:
        crypto["classification_hash"] = classification_hash
    if context_hash is True:
        crypto["context_hash"] = canonical_hash(context)
    elif context_hash is not None:
        crypto["context_hash"] = context_hash
    return {"atp_metadata": meta, "dependencies": list(dependencies), "cryptography": crypto,
            "timestamp": timestamp}


def sketch_message(sk: dict, formula: str) -> str:
    c = sk["cryptography"]
    return proof_hash_message(
        sk["atp_metadata"]["system_uri"], sk["atp_metadata"]["task_id"], c["invocation_hash"],
        c["outcome_hash"], c["dependencies_hash"], sk["timestamp"],
        c["classification_hash"] if formula == "v0.3" else None,
        c["context_hash"] if formula == "v0.3" else None)


def sketch_hash(sk: dict, formula: str) -> str:
    return hashlib.sha256(sketch_message(sk, formula).encode("utf-8")).hexdigest()


def earlier_draft_hash(sk: dict) -> str:
    c = sk["cryptography"]
    msg = earlier_draft_message(sk["atp_metadata"]["system_uri"], sk["atp_metadata"]["task_id"],
                                c["invocation_hash"], c["outcome_hash"], c["dependencies_hash"],
                                sk["timestamp"], c["classification_hash"])
    return hashlib.sha256(msg.encode("utf-8")).hexdigest()


def proof_hash_case(name: str, sk: dict) -> dict:
    formula = formula_of(sk["atp_metadata"]["spec_version"])
    case = {"name": name, "formula": formula, "proof": sk}
    if formula == "v0.3":
        case["classification_canonical"] = rfc8785.dumps(sk["atp_metadata"]["classification"]).decode("utf-8")
        case["classification_hash"] = sk["cryptography"]["classification_hash"]
        case["context_canonical"] = rfc8785.dumps(sk["atp_metadata"]["context"]).decode("utf-8")
        case["context_hash"] = sk["cryptography"]["context_hash"]
    case["message"] = sketch_message(sk, formula)
    case["proof_hash"] = sketch_hash(sk, formula)
    return case


UNCLASSIFIED = {"ontology": {"ontology_version": "0.2.1", "ontology_uri": ONTOLOGY_URI,
                             "capabilities": ["unclassified"]}}
# Members in another order, and characters canonical JSON leaves unescaped.
UNORDERED = {"ontology": {"capabilities": ["translation", "summarization"], "ontology_uri": ONTOLOGY_URI,
                          "work_activities": ["4.A.4.a.5", "4.A.1.b.2.I03.D03"], "occupation": "27-3091.00"},
             "description": "Résumé d\u2019un compte rendu — 検査結果 <1 & >0 \"cité\"\n"}
# Null and empty members: producers omit them (§5.3); a verifier hashes them as received.
WITH_NULLS = {"description": None, "ontology": {"ontology_version": "0.2.1", "ontology_uri": ONTOLOGY_URI,
                                                "occupation": None, "work_activities": [],
                                                "capabilities": ["unclassified"]}}
DEPENDENCY = {"system_uri": f"{EXCHANGE}/systems/lab_analyzer", "task_id": "0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44",
              "evaluations": [{"evaluation_type": "integrity", "evaluation_result": "verified",
                               "evaluated_at": "2026-12-07T10:29:58.5Z"}]}

BASE_SKETCH = sketch(CLASSIFICATION)
assert sketch_hash(BASE_SKETCH, "v0.3") == PROOF_HASH
OTHER_CLASSIFICATION = {"description": "Free-form task description",
                        "ontology": dict(CLASSIFICATION["ontology"], occupation="15-1252.00",
                                         capabilities=["text-generation"])}
V021_SKETCH = sketch(CLASSIFICATION, spec_version="0.2.1", classification_hash=None)

# Delegation through a Construct (§8.5): the Construct c0ffee, its agent a1b2b3 (SYSTEM_URI).
CONSTRUCT_URI = f"{EXCHANGE}/systems/c0ffee"
TOOL_USE = {"ontology": {"ontology_version": "0.3.0", "ontology_uri": "https://agenttrustprotocol.org/ontology/v0.3.0",
                         "capabilities": ["tool-use"]}}
R_TOKEN = "9b2e6f40-1c3d-4e5f-8a7b-6c5d4e3f2a10"   # the Construct's Task for a token-access agent
U1 = "c1a2b3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"        # Tasks the Construct recorded for the agent's calls
U2 = "d2b3c4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"
R_PREV = "e3c4d5f6-a7b8-4c9d-8e0f-2a3b4c5d6e7f"    # an earlier Task of the Construct
R_NEXT = "f4d5e6a7-b8c9-4d0e-9f1a-3b4c5d6e7f80"    # the Task that continues it
A_NEXT = "a5e6f7b8-c9d0-4e1f-8a2b-4c5d6e7f8091"    # the agent's Task within R_NEXT


def dep(system_uri, task_id, evaluated_at=None):
    entry = {"system_uri": system_uri, "task_id": task_id}
    if evaluated_at:
        entry["evaluations"] = [{"evaluation_type": "integrity", "evaluation_result": "verified",
                                 "evaluated_at": evaluated_at}]
    return entry


TOKEN_CALL_SKETCH = sketch(TOOL_USE, system_uri=CONSTRUCT_URI, system_type="construct", task_id=U1,
                           context={"invoked_by": {"system_uri": CONSTRUCT_URI, "task_id": R_TOKEN}},
                           timestamp="2026-12-07T10:29:50.25Z")
TOKEN_R_SKETCH = sketch(UNCLASSIFIED, system_uri=CONSTRUCT_URI, system_type="construct", task_id=R_TOKEN,
                        context=EMPTY_CONTEXT, dependencies=[dep(CONSTRUCT_URI, U1), dep(CONSTRUCT_URI, U2)],
                        timestamp="2026-12-07T10:30:02.5Z")
CONTINUED_SKETCH = sketch(UNCLASSIFIED, system_uri=CONSTRUCT_URI, system_type="construct", task_id=R_NEXT,
                          context=EMPTY_CONTEXT,
                          dependencies=[dep(CONSTRUCT_URI, R_PREV),
                                        dep(SYSTEM_URI, A_NEXT, "2026-12-07T11:02:10.75Z")],
                          timestamp="2026-12-07T11:02:11Z")

ph_cases = [
    proof_hash_case("the Proof Sketch of the §5.1 example: context.invoked_by names the caller's Task", BASE_SKETCH),
    proof_hash_case("an empty context: nothing invoked the Task; context_hash is the hash of \"{}\"",
                    sketch(CLASSIFICATION, context=EMPTY_CONTEXT)),
    proof_hash_case("a Task a Construct recorded for a call made with a token: context.invoked_by names the "
                    "Construct's own Task, no dependencies (§8.5)", TOKEN_CALL_SKETCH),
    proof_hash_case("the Construct's Task for a token-access agent: empty context, and it lists the Tasks "
                    "it recorded for the agent's calls among its dependencies (§8.5)", TOKEN_R_SKETCH),
    proof_hash_case("a Construct's Task that continues an earlier one: it lists the earlier Task and the "
                    "agent's Task among its dependencies (§8.5)", CONTINUED_SKETCH),
    proof_hash_case("unclassified, without a description", sketch(UNCLASSIFIED)),
    proof_hash_case("members in another order, non-ASCII and escaped characters, a dependency, "
                    "a timestamp without fractional seconds, spec_version 0.3.1",
                    sketch(UNORDERED, spec_version="0.3.1", dependencies=[DEPENDENCY],
                           timestamp="2026-12-07T10:30:00Z")),
    proof_hash_case("null and empty members are hashed as recorded", sketch(WITH_NULLS)),
    proof_hash_case("a v0.2.1 Proof Sketch: the v0.2.1 formula, no classification_hash", V021_SKETCH),
    proof_hash_case("a v0.2.0 Proof Sketch: the v0.2.1 formula",
                    sketch(CLASSIFICATION, spec_version="0.2.0", classification_hash=None)),
]

selection = [{"spec_version": v, "formula": formula_of(v)}
             for v in ["0.3.0", "0.3.1", "0.3.10", "0.2.1", "0.2.0", "0.30.0", "0.3", "0.4.0", "1.0.0",
                       "v0.3.0", " 0.3.0", "", None, 0.3]]


def without_spec_version(sk: dict) -> dict:
    meta = {k: v for k, v in sk["atp_metadata"].items() if k != "spec_version"}
    return dict(sk, atp_metadata=meta)


def with_meta(sk: dict, **members) -> dict:
    return dict(sk, atp_metadata=dict(sk["atp_metadata"], **members))


def with_crypto(sk: dict, **members) -> dict:
    return dict(sk, cryptography=dict(sk["cryptography"], **members))


EXTRA_MEMBER = dict(CLASSIFICATION, confidence=0.9)
EXTRA_ONTOLOGY_MEMBER = dict(CLASSIFICATION, ontology=dict(CLASSIFICATION["ontology"], industry="62"))
relabeled = with_meta({**BASE_SKETCH, "cryptography": {k: v for k, v in BASE_SKETCH["cryptography"].items()
                                                       if k not in ("classification_hash", "context_hash")}},
                      spec_version="0.2.1", classification=OTHER_CLASSIFICATION)
del relabeled["atp_metadata"]["context"]
OTHER_CONTEXT = {"invoked_by": {"system_uri": CALLER_URI, "task_id": "5b8e2d3f-9c4a-4f7b-8d6e-3a2f1c0b9d8e"}}


def without_meta(sk: dict, member: str) -> dict:
    return dict(sk, atp_metadata={k: v for k, v in sk["atp_metadata"].items() if k != member})


def without_crypto(sk: dict, member: str) -> dict:
    return dict(sk, cryptography={k: v for k, v in sk["cryptography"].items() if k != member})

# Each negative case is a commit request's proof and proof_hash as an Exchange receives
# them (§11.5), or as a verifier reads them back with the signatures of the first case:
# the system commit signature and the countersignature cover signed_proof_hash.
ph_negative = [
    {"name": "classification changed, classification_hash kept",
     "reason": "classification_hash_mismatch",
     "proof": with_meta(BASE_SKETCH, classification=OTHER_CLASSIFICATION), "proof_hash": PROOF_HASH},
    {"name": "classification and classification_hash changed, proof_hash kept",
     "reason": "proof_hash_mismatch",
     "proof": sketch(OTHER_CLASSIFICATION), "proof_hash": PROOF_HASH},
    {"name": "v0.3 commit relabeled 0.2.1 with another classification, classification_hash removed",
     "reason": "proof_hash_mismatch", "proof": relabeled, "proof_hash": PROOF_HASH},
    {"name": "v0.3 commit relabeled 0.2.1, classification_hash kept",
     "reason": "classification_hash_not_allowed",
     "proof": with_meta(BASE_SKETCH, spec_version="0.2.1"), "proof_hash": PROOF_HASH},
    {"name": "v0.2.1 sketch given a classification_hash, proof_hash by the v0.2.1 formula",
     "reason": "classification_hash_not_allowed",
     "proof": with_crypto(V021_SKETCH, classification_hash=CLASSIFICATION_HASH),
     "proof_hash": sketch_hash(V021_SKETCH, "v0.2.1")},
    {"name": "v0.2.1 commit relabeled 0.3.0 with a classification_hash, proof_hash kept",
     "reason": "proof_hash_mismatch",
     "proof": BASE_SKETCH, "proof_hash": sketch_hash(V021_SKETCH, "v0.2.1")},
    {"name": "v0.3 sketch without classification_hash, proof_hash by the v0.2.1 formula",
     "reason": "classification_hash_missing",
     "proof": sketch(CLASSIFICATION, classification_hash=None),
     "proof_hash": sketch_hash(BASE_SKETCH, "v0.2.1")},
    {"name": "v0.3 sketch with the proof_hash of the v0.2.1 formula",
     "reason": "proof_hash_mismatch",
     "proof": BASE_SKETCH, "proof_hash": sketch_hash(BASE_SKETCH, "v0.2.1")},
    {"name": "classification_hash in uppercase", "reason": "hash_format",
     "proof": with_crypto(BASE_SKETCH, classification_hash="sha256:" + CLASSIFICATION_HASH[7:].upper()),
     "proof_hash": PROOF_HASH},
    {"name": "classification_hash without the sha256: prefix", "reason": "hash_format",
     "proof": with_crypto(BASE_SKETCH, classification_hash=CLASSIFICATION_HASH[7:]),
     "proof_hash": PROOF_HASH},
    {"name": "context changed after commit, context_hash kept", "reason": "context_hash_mismatch",
     "proof": with_meta(BASE_SKETCH, context=OTHER_CONTEXT), "proof_hash": PROOF_HASH},
    {"name": "context changed after commit to the empty context, context_hash kept", "reason": "context_hash_mismatch",
     "proof": with_meta(BASE_SKETCH, context=EMPTY_CONTEXT), "proof_hash": PROOF_HASH},
    {"name": "context and context_hash changed after commit, proof_hash kept", "reason": "proof_hash_mismatch",
     "proof": sketch(CLASSIFICATION, context=OTHER_CONTEXT), "proof_hash": PROOF_HASH},
    {"name": "v0.3 sketch without context (context_hash of the empty context kept)", "reason": "context_missing",
     "proof": without_meta(sketch(CLASSIFICATION, context=EMPTY_CONTEXT), "context"),
     "proof_hash": sketch_hash(sketch(CLASSIFICATION, context=EMPTY_CONTEXT), "v0.3")},
    {"name": "v0.3 sketch without context_hash", "reason": "context_hash_missing",
     "proof": without_crypto(BASE_SKETCH, "context_hash"), "proof_hash": PROOF_HASH},
    {"name": "v0.3 sketch with the proof_hash of an earlier draft of v0.3 (message ending at classification_hash)",
     "reason": "proof_hash_mismatch", "proof": BASE_SKETCH, "proof_hash": earlier_draft_hash(BASE_SKETCH)},
    {"name": "v0.2.1 sketch given a context and context_hash, proof_hash by the v0.2.1 formula",
     "reason": "context_not_allowed",
     "proof": with_crypto(with_meta(V021_SKETCH, context=CONTEXT), context_hash=CONTEXT_HASH),
     "proof_hash": sketch_hash(V021_SKETCH, "v0.2.1")},
    {"name": "context_hash in uppercase", "reason": "hash_format",
     "proof": with_crypto(BASE_SKETCH, context_hash="sha256:" + CONTEXT_HASH[7:].upper()),
     "proof_hash": PROOF_HASH},
]
for extra_name, extra in [("classification with a member outside §6.1", EXTRA_MEMBER),
                          ("ontology with a member outside §6.1", EXTRA_ONTOLOGY_MEMBER)]:
    sk = sketch(extra)
    ph_negative.append({"name": extra_name + ", hashes consistent", "reason": "classification_member",
                        "proof": sk, "proof_hash": sketch_hash(sk, "v0.3")})
for extra_name, extra in [("context with a member outside §5.1", dict(CONTEXT, reason="delegated")),
                          ("invoked_by with a member outside §5.1",
                           {"invoked_by": dict(CONTEXT["invoked_by"], commit_id="5d1c2b3a-7e8f-4a9b-8c0d-1e2f3a4b5c6d")})]:
    sk = sketch(CLASSIFICATION, context=extra)
    ph_negative.append({"name": extra_name + ", hashes consistent", "reason": "context_member",
                        "proof": sk, "proof_hash": sketch_hash(sk, "v0.3")})
for version in ["0.30.0", "0.4.0", "0.3", ""]:
    sk = sketch(CLASSIFICATION, spec_version=version)
    ph_negative.append({"name": f"spec_version {version!r} selects no formula", "reason": "spec_version",
                        "proof": sk, "proof_hash": sketch_hash(sk, "v0.3")})
ph_negative.append({"name": "spec_version absent", "reason": "spec_version",
                    "proof": without_spec_version(BASE_SKETCH), "proof_hash": PROOF_HASH})
for neg in ph_negative:
    neg["expect"] = "rejected"

# The integrity check of §9.2: a full Proof, as a Challenge returns it, against its sketch.
# The request was unsigned; the invocation records what identified the caller (§5.1).
FULL_INVOCATION = {"method": "query", "trigger": {"source": "agent", "requester_system_uri": CALLER_URI,
                                                  "caller_task_id": CALLER_TASK_ID, "authenticated": True},
                   "input": {"query": "Summarize the attached report."}}
# A request that identifies no caller's Task: the context is empty.
UNINVOKED_INVOCATION = {"method": "query", "trigger": {"source": "user_api", "authenticated": True},
                        "input": {"query": "Summarize the attached report."}}
FULL_OUTCOME = {"result": {"response": "The report finds three open issues.", "actions": []},
                "status": "success", "error": None}
INTEGRITY_SKETCH = sketch(CLASSIFICATION, inv=canonical_hash(FULL_INVOCATION), out=canonical_hash(FULL_OUTCOME))


def full_proof(sk: dict, invocation=None, **overrides) -> dict:
    proof = {"atp_metadata": sk["atp_metadata"], "invocation": invocation or FULL_INVOCATION, "outcome": FULL_OUTCOME,
             "dependencies": sk["dependencies"], "cryptography": sk["cryptography"],
             "timestamp": sk["timestamp"],
             "storage": {"created_at": "2026-12-07T10:30:05.9Z", "ttl_days": 90,
                         "expires_at": "2027-03-07T10:30:05.9Z"}}
    proof.update(overrides)
    return proof


OTHER_SKETCH = sketch(OTHER_CLASSIFICATION, inv=INTEGRITY_SKETCH["cryptography"]["invocation_hash"],
                      out=INTEGRITY_SKETCH["cryptography"]["outcome_hash"])
V021_INTEGRITY_SKETCH = sketch(CLASSIFICATION, spec_version="0.2.1", classification_hash=None,
                               inv=INTEGRITY_SKETCH["cryptography"]["invocation_hash"],
                               out=INTEGRITY_SKETCH["cryptography"]["outcome_hash"])
OTHER_CONTEXT_SKETCH = sketch(CLASSIFICATION, context=OTHER_CONTEXT,
                              inv=INTEGRITY_SKETCH["cryptography"]["invocation_hash"],
                              out=INTEGRITY_SKETCH["cryptography"]["outcome_hash"])
HIDDEN_CALLER_SKETCH = sketch(CLASSIFICATION, context=EMPTY_CONTEXT,
                              inv=INTEGRITY_SKETCH["cryptography"]["invocation_hash"],
                              out=INTEGRITY_SKETCH["cryptography"]["outcome_hash"])
UNINVOKED_SKETCH = sketch(CLASSIFICATION, context=EMPTY_CONTEXT, inv=canonical_hash(UNINVOKED_INVOCATION),
                          out=INTEGRITY_SKETCH["cryptography"]["outcome_hash"])
integrity_cases = [
    {"name": "the Proof as recorded", "expect": "verified",
     "sketch": INTEGRITY_SKETCH, "proof": full_proof(INTEGRITY_SKETCH)},
    {"name": "classification changed in the Proof, its classification_hash kept", "expect": "compromised",
     "sketch": INTEGRITY_SKETCH,
     "proof": full_proof(INTEGRITY_SKETCH, atp_metadata=dict(INTEGRITY_SKETCH["atp_metadata"],
                                                             classification=OTHER_CLASSIFICATION))},
    {"name": "classification and classification_hash changed in the Proof", "expect": "compromised",
     "sketch": INTEGRITY_SKETCH, "proof": full_proof(OTHER_SKETCH)},
    {"name": "the Proof carries no classification_hash", "expect": "compromised",
     "sketch": INTEGRITY_SKETCH,
     "proof": full_proof(INTEGRITY_SKETCH, cryptography={k: v for k, v in INTEGRITY_SKETCH["cryptography"].items()
                                                         if k != "classification_hash"})},
    {"name": "the sketch is served with another classification (step 9)", "expect": "compromised",
     "sketch": with_meta(INTEGRITY_SKETCH, classification=OTHER_CLASSIFICATION),
     "proof": full_proof(INTEGRITY_SKETCH)},
    {"name": "the sketch is served without classification_hash", "expect": "compromised",
     "sketch": {**INTEGRITY_SKETCH, "cryptography": {k: v for k, v in INTEGRITY_SKETCH["cryptography"].items()
                                                     if k != "classification_hash"}},
     "proof": full_proof(INTEGRITY_SKETCH)},
    {"name": "context changed in the Proof, its context_hash kept (steps 10–11)", "expect": "compromised",
     "sketch": INTEGRITY_SKETCH,
     "proof": full_proof(INTEGRITY_SKETCH, atp_metadata=dict(INTEGRITY_SKETCH["atp_metadata"], context=OTHER_CONTEXT))},
    {"name": "the Proof carries no context_hash", "expect": "compromised",
     "sketch": INTEGRITY_SKETCH,
     "proof": full_proof(INTEGRITY_SKETCH, cryptography={k: v for k, v in INTEGRITY_SKETCH["cryptography"].items()
                                                         if k != "context_hash"})},
    {"name": "the Proof carries no context", "expect": "compromised",
     "sketch": INTEGRITY_SKETCH,
     "proof": full_proof(INTEGRITY_SKETCH, atp_metadata={k: v for k, v in INTEGRITY_SKETCH["atp_metadata"].items()
                                                         if k != "context"})},
    {"name": "the sketch is served with another context (step 12)", "expect": "compromised",
     "sketch": with_meta(INTEGRITY_SKETCH, context=OTHER_CONTEXT), "proof": full_proof(INTEGRITY_SKETCH)},
    {"name": "context names another Task than the recorded request, hashes consistent (step 13)",
     "expect": "compromised", "sketch": OTHER_CONTEXT_SKETCH, "proof": full_proof(OTHER_CONTEXT_SKETCH)},
    {"name": "empty context although the recorded request identifies the caller, hashes consistent (step 13)",
     "expect": "compromised", "sketch": HIDDEN_CALLER_SKETCH, "proof": full_proof(HIDDEN_CALLER_SKETCH)},
    {"name": "empty context, and the recorded request identifies no caller", "expect": "verified",
     "sketch": UNINVOKED_SKETCH, "proof": full_proof(UNINVOKED_SKETCH, invocation=UNINVOKED_INVOCATION)},
    {"name": "a v0.2.1 Proof and sketch: steps 7–13 are skipped", "expect": "verified",
     "sketch": V021_INTEGRITY_SKETCH, "proof": full_proof(V021_INTEGRITY_SKETCH)},
    {"name": "a v0.2.1 Proof and sketch with different classifications: not bound in v0.2.1",
     "expect": "verified", "sketch": V021_INTEGRITY_SKETCH,
     "proof": full_proof(V021_INTEGRITY_SKETCH, atp_metadata=dict(V021_INTEGRITY_SKETCH["atp_metadata"],
                                                                  classification=OTHER_CLASSIFICATION))},
]

proof_hash_vectors = {
    "description": "proof_hash (§5.5). A v0.3 Proof Sketch (spec_version beginning \"0.3.\") carries "
                   "cryptography.classification_hash = \"sha256:\" + hex(SHA-256(RFC 8785 canonical JSON of "
                   "atp_metadata.classification)), atp_metadata.context (the empty object when nothing invoked "
                   "the Task, §5.1), and cryptography.context_hash = \"sha256:\" + hex(SHA-256(RFC 8785 "
                   "canonical JSON of atp_metadata.context)); proof_hash = hex(SHA-256(UTF-8(system_uri|task_id|"
                   "invocation_hash|outcome_hash|dependencies_hash|timestamp|classification_hash|context_hash))). "
                   "A v0.2.1 Proof Sketch (spec_version beginning \"0.2.\") carries neither classification_hash "
                   "nor context nor context_hash, and its message ends at timestamp. Any other spec_version "
                   "selects no formula. In each case message is the UTF-8 text hashed, and "
                   "classification_canonical and context_canonical the texts hashed into classification_hash "
                   "and context_hash. The message of earlier drafts of v0.3, which ends at classification_hash, "
                   "is retired.",
    "selection": {
        "description": "The formula a sketch's atp_metadata.spec_version selects; null: none, the commit is "
                       "rejected and the sketch fails verification.",
        "cases": selection,
    },
    "cases": ph_cases,
    "negative": {
        "description": "Commit requests an Exchange rejects (§11.5), each given by its proof and proof_hash; "
                       "a verifier that reads such a sketch back with the signatures of the first case fails "
                       "it the same way. reason: classification_hash_mismatch (the hash recomputed from "
                       "proof.atp_metadata.classification differs), proof_hash_mismatch (proof_hash recomputed "
                       "with the formula selected differs, so no signature over the given proof_hash covers "
                       "this sketch), classification_hash_missing, classification_hash_not_allowed (a v0.2.1 "
                       "sketch carries one), classification_member (a member outside §6.1), "
                       "context_hash_mismatch (the hash recomputed from proof.atp_metadata.context differs), "
                       "context_missing, context_hash_missing, context_not_allowed (a v0.2.1 sketch carries "
                       "a context or context_hash), context_member (a member outside §5.1), hash_format, "
                       "spec_version (no formula selected). An implementation may report the first failing "
                       "check; the cases are built so that the named one fails.",
        "cases": ph_negative,
    },
    "integrity": {
        "description": "The check of §9.2: the full Proof a Challenge returns against the committed Proof "
                       "Sketch. verified: every step passes; compromised: a step fails. Step 13 compares the "
                       "context with the caller the recorded request identifies; these Proofs record an unsigned "
                       "request, whose caller is invocation.trigger.requester_system_uri and "
                       "invocation.trigger.caller_task_id (§5.1).",
        "cases": integrity_cases,
    },
}

# ── Exchange countersignature key and cases (§11.4) ─────────────────────────────
ex_seed = bytes(range(32))
ex_pk, ex_sk = keypair(ex_seed)
EX_KID = "exchange-2026-12"
other_pk, _ = keypair(bytes([0xFF] * 32))
# A retired Exchange key: it stays listed at GET /exchange/keys with valid_until.
prev_seed = bytes(range(32, 64))
prev_pk, prev_sk = keypair(prev_seed)
PREV_KID = "exchange-2026-06"
signers = {EX_KID: ex_sk, PREV_KID: prev_sk}

cs_cases = []
for commit_id, cataloged_at, kid in [
    ("5d1c2b3a-7e8f-4a9b-8c0d-1e2f3a4b5c6d", "2026-12-07T10:30:00.41Z", EX_KID),
    ("0e8b3c1d-2f4a-4b5c-9d6e-7f8091a2b3c4", "2026-12-07T10:30:01Z", EX_KID),
    ("7a6b5c4d-3e2f-4a1b-8c9d-0e1f2a3b4c5d", "2026-12-07T10:30:02.123456Z", EX_KID),
    ("3c2b1a09-8f7e-4d6c-9b5a-4f3e2d1c0b9a", "2026-11-02T08:00:00.5Z", PREV_KID),
]:
    msg = "|".join([commit_id, TASK_ID, SYSTEM_ID, PROOF_HASH, cataloged_at])
    cs_cases.append({
        "commit_id": commit_id, "task_id": TASK_ID, "system_id": SYSTEM_ID,
        "proof_hash": PROOF_HASH, "cataloged_at": cataloged_at, "message": msg,
        "signature": {"alg": "ML-DSA-65", "kid": kid, "sig": b64url(sign(signers[kid], msg.encode("utf-8")))},
    })

countersignature = {
    "description": "ML-DSA-65 over UTF-8(commit_id|task_id|system_id|proof_hash|cataloged_at); "
                   "the commit response carries signature {alg, kid, sig} with sig in base64url (spec §11.4).",
    "key": {
        "alg": "ML-DSA-65", "kid": EX_KID, "seed_hex": ex_seed.hex(),
        "private_key_pem": pkcs8_seed_pem(ex_seed),
        "jwk": jwk(ex_pk, EX_KID),
    },
    "previous_keys": [{"alg": "ML-DSA-65", "kid": PREV_KID, "seed_hex": prev_seed.hex(),
                       "jwk": dict(jwk(prev_pk, PREV_KID), valid_from="2026-06-01T00:00:00Z",
                                   valid_until="2026-12-01T00:00:00Z")}],
    "exchange_keys_response": {"keys": [
        dict(jwk(ex_pk, EX_KID), valid_from="2026-12-01T00:00:00Z"),
        dict(jwk(prev_pk, PREV_KID), valid_from="2026-06-01T00:00:00Z", valid_until="2026-12-01T00:00:00Z"),
    ]},
    "cases": cs_cases,
    "negative": [
        {"name": "tampered proof_hash", "mutate": "proof_hash", "expect": "invalid"},
        {"name": "tampered cataloged_at", "mutate": "cataloged_at", "expect": "invalid"},
        {"name": "another key", "mutate": "public_key", "public_key": b64url(other_pk), "expect": "invalid"},
        {"name": "truncated signature", "mutate": "sig_truncate", "expect": "invalid"},
    ],
}

# ── System key, registration, and DID (§4.5, §4.6) ──────────────────────────────
sys_seed = bytes([0x42] * 32)
sys_pk, sys_sk = keypair(sys_seed)
imposter_pk, imposter_sk = keypair(bytes([0x24] * 32))

registration_request = {
    "name": "Medical Analysis Agent",
    "type": "agent",
    "url": "https://medical-agent.example.com",
    "proof_ttl_seconds": 7776000,
    "keys": [{"kid": "k1", "alg": "ML-DSA-65", "public_key": b64url(sys_pk)}],
}
KEY_PROOF_PREFIX = b"atp-key-proof|"
reg_canonical = rfc8785.dumps(registration_request)
registration = {
    "description": "key_proof: a signature by each key over UTF-8(\"atp-key-proof|\") followed by the RFC 8785 "
                   "canonical JSON of the request without key_proof (spec §4.5).",
    "system_key": {"alg": "ML-DSA-65", "kid": "k1", "seed_hex": sys_seed.hex(), "jwk": jwk(sys_pk)},
    "request_without_key_proof": registration_request,
    "canonical": reg_canonical.decode("utf-8"),
    "message": (KEY_PROOF_PREFIX + reg_canonical).decode("utf-8"),
    "key_proof": [{"kid": "k1", "sig": b64url(sign(sys_sk, KEY_PROOF_PREFIX + reg_canonical))}],
}

# ── Key change: POST /systems/{id}/keys (§4.6) ──────────────────────────────────
k2_seed = bytes([0x43] * 32)
k2_pk, k2_sk = keypair(k2_seed)
key_change_request = {
    "iat": "2026-12-03T10:00:00Z",
    "keys": [{"kid": "k2", "alg": "ML-DSA-65", "public_key": b64url(k2_pk)}],
    "retire": [{"kid": "k1", "valid_until": "2026-12-10T00:00:00Z"}],
}
kc_canonical = rfc8785.dumps(key_change_request)
kc_message = KEY_PROOF_PREFIX + kc_canonical
key_change = {
    "description": "key_proof: a signature by a currently valid key (k1, authorization) and by each new key "
                   "(k2, possession) over UTF-8(\"atp-key-proof|\") + canonical JSON of the request without "
                   "key_proof. iat must lie within 300 seconds of receipt; a key_proof seen before is refused.",
    "new_key": {"alg": "ML-DSA-65", "kid": "k2", "seed_hex": k2_seed.hex(), "jwk": jwk(k2_pk)},
    "request_without_key_proof": key_change_request,
    "canonical": kc_canonical.decode("utf-8"),
    "message": kc_message.decode("utf-8"),
    "key_proof": [{"kid": "k1", "sig": b64url(sign(sys_sk, kc_message))},
                  {"kid": "k2", "sig": b64url(sign(k2_sk, kc_message))}],
    "key_history_after": {"keys": [
        dict(jwk(sys_pk, "k1"), valid_from="2026-12-01T00:00:00Z", valid_until="2026-12-10T00:00:00Z"),
        dict(jwk(k2_pk, "k2"), valid_from="2026-12-03T10:00:00Z"),
    ]},
    "negative": [
        {"name": "signed without the atp-key-proof| prefix", "expect": "invalid",
         "key_proof": [{"kid": "k1", "sig": b64url(sign(sys_sk, kc_canonical))}]},
    ],
}

did_document = {
    "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/jwk/v1"],
    "id": SYSTEM_DID,
    "verificationMethod": [{
        "id": SYSTEM_DID + "#k1", "type": "JsonWebKey", "controller": SYSTEM_DID, "publicKeyJwk": jwk(sys_pk),
    }],
    "authentication": ["#k1"],
    "assertionMethod": ["#k1"],
    "capabilityDelegation": ["#k1"],
    "capabilityInvocation": ["#k1"],
    "service": [{"id": "#atp-challenge", "type": "ATPChallenge", "serviceEndpoint": registration_request["url"]}],
}

did_cases = []
for uri in [SYSTEM_URI, "https://api.example.com/api/v1/systems/a1b2b3", "https://localhost:8443/systems/a1b2b3"]:
    d = did_from_uri(uri)
    did_cases.append({"system_uri": uri, "did": d, "document_url": did_document_url(d)})

# ── System commit signature (§11.6) ─────────────────────────────────────────────
commit_msg = "atp-commit|" + PROOF_HASH
system_commit_signature = {
    "description": "The committing system signs UTF-8(\"atp-commit|\" + proof_hash) with a registered key "
                   "valid at receipt; the commit request carries system_signature {kid, alg, sig} (spec §11.6).",
    "proof_hash_inputs": {
        "system_uri": SYSTEM_URI, "task_id": TASK_ID, "invocation_hash": INV, "outcome_hash": OUT,
        "dependencies_hash": DEPS_EMPTY, "timestamp": TIMESTAMP,
        "classification": CLASSIFICATION, "classification_hash": CLASSIFICATION_HASH,
        "context": CONTEXT, "context_hash": CONTEXT_HASH,
    },
    "proof_hash": PROOF_HASH,
    "message": commit_msg,
    "system_signature": {"kid": SYSTEM_DID + "#k1", "alg": "ML-DSA-65",
                         "sig": b64url(sign(sys_sk, commit_msg.encode("utf-8")))},
    "negative": [
        {"name": "signed by a key not registered under the kid", "expect": "invalid",
         "system_signature": {"kid": SYSTEM_DID + "#k1", "alg": "ML-DSA-65",
                              "sig": b64url(sign(imposter_sk, commit_msg.encode("utf-8")))}},
        {"name": "signature over another proof_hash", "expect": "invalid",
         "system_signature": {"kid": SYSTEM_DID + "#k1", "alg": "ML-DSA-65",
                              "sig": b64url(sign(sys_sk, ("atp-commit|" + "0" * 64).encode("utf-8")))}},
        {"name": "message without the atp-commit prefix", "expect": "invalid",
         "system_signature": {"kid": SYSTEM_DID + "#k1", "alg": "ML-DSA-65",
                              "sig": b64url(sign(sys_sk, PROOF_HASH.encode("utf-8")))}},
        {"name": "kid of another system's DID", "expect": "rejected",
         "system_signature": {"kid": did_from_uri(f"{EXCHANGE}/systems/c9d8e7") + "#k1", "alg": "ML-DSA-65",
                              "sig": b64url(sign(sys_sk, commit_msg.encode("utf-8")))}},
    ],
}

# ── Signed assessments: POST /assess (§9.3) ────────────────────────────────────
ASSESS_PREFIX = b"atp-assess|"
ASSESSOR_ID = "c9d8e7"
ASSESSOR_URI = f"{EXCHANGE}/systems/{ASSESSOR_ID}"
ASSESSOR_DID = did_from_uri(ASSESSOR_URI)
assessor_seeds = {"k1": bytes([0x51] * 32), "k2": bytes([0x52] * 32), "k3": bytes([0x53] * 32),
                  "k4": bytes([0x54] * 32)}
assessor_keys = {kid: keypair(seed) for kid, seed in assessor_seeds.items()}
a_pk, a_sk = assessor_keys["k1"]


def assess_message(request: dict) -> bytes:
    return ASSESS_PREFIX + rfc8785.dumps(request)


def assessor_signature(request: dict, sk: bytes, kid: str, did: str = ASSESSOR_DID, msg: bytes = None) -> dict:
    return {"kid": did + "#" + kid, "alg": "ML-DSA-65",
            "sig": b64url(sign(sk, msg if msg is not None else assess_message(request)))}


def signed(request: dict, sig: dict) -> dict:
    return dict(request, assessor_signature=sig)


# The record an Integrity assessor examined: the Proof returned by the Challenge.
evidence_record = {
    "atp_metadata": {"spec_version": "0.3.0", "system_uri": SYSTEM_URI, "system_type": "agent", "task_id": TASK_ID},
    "invocation": {"input": "Summarize the attached report."},
    "outcome": {"response": "The report finds three open issues."},
    "dependencies": [],
    "timestamp": "2026-12-07T10:30:00.123Z",
}
EVIDENCE_HASH = "sha256:" + hashlib.sha256(rfc8785.dumps(evidence_record)).hexdigest()
# evidence_hash is over the canonical JSON of the record, whatever JSON value the record is:
# a string is hashed with its quotes and escapes, not as its bare characters.
evidence_hash_cases = [
    {"name": "an object: the Proof a Challenge returned", "record": evidence_record},
    {"name": "a string: hashed as canonical JSON, with its quotes", "record": "report-2026-12-07.pdf"},
    {"name": "a string with characters that canonical JSON escapes", "record": "line 1\nline \"2\" — fin"},
    {"name": "an array", "record": ["a", 1, None, True]},
    {"name": "a number", "record": 1.0},
]
for c in evidence_hash_cases:
    canonical = rfc8785.dumps(c["record"])
    c["canonical"] = canonical.decode("utf-8")
    c["evidence_hash"] = "sha256:" + hashlib.sha256(canonical).hexdigest()
assert evidence_hash_cases[0]["evidence_hash"] == EVIDENCE_HASH

quality_request = {
    "assessor_system_id": ASSESSOR_ID,
    "assessed_system_id": SYSTEM_ID,
    "assessed_task_id": TASK_ID,
    "dimension": "quality",
    "assessment": "passed",
    "assessed_at": "2026-12-07T11:00:01.456Z",
    "assessor_task_id": "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c",
}
integrity_request = {
    "assessor_system_id": ASSESSOR_ID,
    "assessed_system_id": SYSTEM_ID,
    "assessed_task_id": TASK_ID,
    "dimension": "integrity",
    "assessment": "verified",
    "assessed_at": "2026-12-07T11:05:00Z",
    "assessor_task_id": "2b4c6d8e-0f1a-4b3c-9d5e-7f8091a2b3c4",
    "evidence_hash": EVIDENCE_HASH,
}

assess_cases = []
for name, req in [("quality verdict (the example of §9.3)", quality_request),
                  ("integrity verdict with evidence_hash", integrity_request)]:
    canonical = rfc8785.dumps(req)
    sig = assessor_signature(req, a_sk, "k1")
    case = {"name": name, "request_without_signature": req, "canonical": canonical.decode("utf-8"),
            "message": (ASSESS_PREFIX + canonical).decode("utf-8"), "assessor_signature": sig,
            "request": signed(req, sig)}
    if "evidence_hash" in req:
        case["evidence_record"] = evidence_record
    # The assessment as a later read returns it (§9.3): the request exactly as signed,
    # the signature, and the receipt time; a reader verifies over "atp-assess|" + the
    # canonical JSON of signed_request with a key valid at recorded_at.
    read = {"signed_request": req, "assessor_signature": sig}
    if "evidence_hash" in req:
        read["evidence_hash"] = req["evidence_hash"]
    read["recorded_at"] = "2026-12-07T11:00:02Z" if req is quality_request else "2026-12-07T11:05:00.5Z"
    case["read"] = read
    assess_cases.append(case)

q_sig = assess_cases[0]["assessor_signature"]
assess_negative = [
    {"name": "missing assessor_signature", "expect": "rejected", "request": quality_request},
    {"name": "signed by a key not registered under the kid", "expect": "invalid",
     "request": signed(quality_request, assessor_signature(quality_request, imposter_sk, "k1"))},
    {"name": "signed by another system's key under the assessor's kid", "expect": "invalid",
     "request": signed(quality_request, assessor_signature(quality_request, sys_sk, "k1"))},
    {"name": "kid of another system's DID", "expect": "rejected",
     "request": signed(quality_request, assessor_signature(quality_request, sys_sk, "k1", did=SYSTEM_DID))},
    {"name": "assessment changed after signing", "expect": "invalid",
     "request": signed(dict(quality_request, assessment="failed"), q_sig)},
    {"name": "assessed_task_id changed after signing", "expect": "invalid",
     "request": signed(dict(quality_request, assessed_task_id="0e8b3c1d-2f4a-4b5c-9d6e-7f8091a2b3c4"), q_sig)},
    {"name": "evidence_hash added after signing", "expect": "invalid",
     "request": signed(dict(quality_request, evidence_hash=EVIDENCE_HASH), q_sig)},
    {"name": "signed without the atp-assess| prefix", "expect": "invalid",
     "request": signed(quality_request, assessor_signature(quality_request, a_sk, "k1",
                                                           msg=rfc8785.dumps(quality_request)))},
    {"name": "signed over non-canonical JSON", "expect": "invalid",
     "request": signed(quality_request, assessor_signature(quality_request, a_sk, "k1",
                                                           msg=ASSESS_PREFIX + json.dumps(quality_request).encode("utf-8")))},
    {"name": "signed with assessor_signature left in the message", "expect": "invalid",
     "request": signed(quality_request, assessor_signature(quality_request, a_sk, "k1",
                                                           msg=assess_message(signed(quality_request, q_sig))))},
]
for name, bad in [("malformed evidence_hash: uppercase hex", "sha256:" + EVIDENCE_HASH[7:].upper()),
                  ("malformed evidence_hash: no sha256: prefix", EVIDENCE_HASH[7:]),
                  ("malformed evidence_hash: 63 hex digits", EVIDENCE_HASH[:-1])]:
    req = dict(quality_request, evidence_hash=bad)
    assess_negative.append({"name": name + " (validly signed)", "expect": "rejected",
                            "request": signed(req, assessor_signature(req, a_sk, "k1"))})

ASSESS_RECEIVED_AT = "2026-12-07T11:00:02Z"
assessor_key_history = {"keys": [
    dict(jwk(assessor_keys["k1"][0], "k1"), valid_from="2026-12-01T00:00:00Z"),
    dict(jwk(assessor_keys["k2"][0], "k2"), valid_from="2026-12-01T00:00:00Z", valid_until="2026-12-05T00:00:00Z"),
    dict(jwk(assessor_keys["k3"][0], "k3"), valid_from="2026-12-01T00:00:00Z",
         compromised_since="2026-12-06T00:00:00Z"),
    dict(jwk(assessor_keys["k4"][0], "k4"), valid_from="2027-01-01T00:00:00Z"),
]}
key_validity = []
for kid, expect, reason in [("k1", "accepted", "valid at receipt"),
                            ("k2", "rejected", "retired: valid_until is before receipt"),
                            ("k3", "rejected", "compromised: compromised_since is before receipt"),
                            ("k4", "rejected", "not yet valid: valid_from is after receipt")]:
    key_validity.append({"kid": kid, "expect": expect, "reason": reason,
                         "request": signed(quality_request, assessor_signature(quality_request, assessor_keys[kid][1], kid))})

# Reads verified at recorded_at: a key retired or compromised since receipt still verifies
# assessments recorded while it was valid.
early_request = dict(quality_request, assessed_at="2026-12-04T11:59:00Z",
                     assessed_task_id="5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b")
read_cases = []
for kid, recorded_at, expect, reason in [
    ("k2", "2026-12-04T12:00:00Z", "accepted", "recorded before valid_until; the key is retired since"),
    ("k3", "2026-12-05T12:00:00Z", "accepted", "recorded before compromised_since; the key is compromised since"),
    ("k2", "2026-12-05T00:00:00Z", "rejected", "recorded at valid_until: the key was no longer valid"),
    ("k3", "2026-12-06T00:00:01Z", "rejected", "recorded after compromised_since"),
]:
    read_cases.append({"kid": kid, "expect": expect, "reason": reason, "read": {
        "signed_request": early_request,
        "assessor_signature": assessor_signature(early_request, assessor_keys[kid][1], kid),
        "recorded_at": recorded_at}})
q_read = assess_cases[0]["read"]
read_cases.append({"kid": "k1", "expect": "invalid", "reason": "signed_request altered in the read",
                   "read": dict(q_read, signed_request=dict(quality_request, assessment="failed"))})

assessment_signature = {
    "description": "POST /assess carries assessor_signature {kid, alg, sig}: ML-DSA-65 over UTF-8(\"atp-assess|\") "
                   "followed by the RFC 8785 canonical JSON of the request without assessor_signature, by a key of "
                   "the assessor valid at receipt (§4.6); kid is the key's DID URL. evidence_hash, when present, "
                   "is \"sha256:\" + 64 lowercase hex digits of the canonical JSON of the record examined. "
                   "expect \"invalid\": the signature does not verify; \"rejected\": refused before or "
                   "regardless of verification. Later assessment reads return signed_request (the request "
                   "exactly as signed), assessor_signature, evidence_hash, and the receipt time recorded_at; a "
                   "reader verifies over \"atp-assess|\" + canonical JSON of signed_request with a key valid "
                   "at recorded_at. Each case's read shows that form.",
    "assessor": {"system_id": ASSESSOR_ID, "system_uri": ASSESSOR_URI, "did": ASSESSOR_DID,
                 "key": {"alg": "ML-DSA-65", "kid": "k1", "seed_hex": assessor_seeds["k1"].hex(), "jwk": jwk(a_pk)}},
    "cases": assess_cases,
    "evidence_hash": {
        "description": "evidence_hash = \"sha256:\" + hex(SHA-256(canonical)), where canonical is the RFC 8785 "
                       "canonical JSON of the record examined (§5.3, §9.3). A record that is a JSON string is "
                       "hashed in its canonical JSON form, quotes and escapes included.",
        "cases": evidence_hash_cases,
    },
    "negative": assess_negative,
    "key_validity": {
        "description": "The assessor's key history and the Exchange's receipt time; each request is the quality "
                       "case signed by the named key.",
        "received_at": ASSESS_RECEIVED_AT,
        "seeds_hex": {kid: seed.hex() for kid, seed in assessor_seeds.items()},
        "key_history": assessor_key_history,
        "cases": key_validity,
        "reads": {
            "description": "Assessment reads checked by a reader against key_history: the signature over "
                           "\"atp-assess|\" + canonical JSON of signed_request, with the key valid at recorded_at.",
            "cases": read_cases,
        },
    },
}

# ── Canonical JSON: texts that are refused (§5.3) ───────────────────────────────
# Each text is the JSON text itself, as a string. This generator checks only the accepted
# ones; the refused ones are what RFC 7493 (I-JSON) excludes.
cj_accepted = [
    {"name": "the largest integer", "text": '{"n":9007199254740991,"m":-9007199254740991}'},
    {"name": "a number beyond 2^53 written with an exponent", "text": '{"n":1e16}'},
    {"name": "a number beyond 2^53 written with a fraction", "text": '{"n":9007199254740992.0}'},
    {"name": "a surrogate pair, escaped", "text": '{"s":"\\ud83d\\ude00"}'},
    {"name": "the same member name in different objects", "text": '{"a":{"x":1},"b":{"x":2}}'},
]
for c in cj_accepted:
    c["canonical"] = rfc8785.dumps(json.loads(c["text"])).decode("utf-8")
cj_refused = [
    {"name": "duplicate member name", "reason": "duplicate_member", "text": '{"a":1,"a":2}'},
    {"name": "duplicate member name in a nested object", "reason": "duplicate_member",
     "text": '{"p":[{"k":"v","k":"v"}]}'},
    {"name": "duplicate member name, one spelled with an escape", "reason": "duplicate_member",
     "text": '{"a":1,"\\u0061":2}'},
    {"name": "unpaired high surrogate", "reason": "lone_surrogate", "text": '{"s":"\\ud800"}'},
    {"name": "unpaired low surrogate", "reason": "lone_surrogate", "text": '{"s":"x\\udc00y"}'},
    {"name": "surrogates in the wrong order", "reason": "lone_surrogate", "text": '{"s":"\\ude00\\ud83d"}'},
    {"name": "unpaired surrogate in a member name", "reason": "lone_surrogate", "text": '{"\\ud800":1}'},
    {"name": "integer above 2^53 - 1", "reason": "integer_range", "text": '{"n":9007199254740992}'},
    {"name": "integer below -(2^53 - 1)", "reason": "integer_range", "text": '{"n":-9007199254740992}'},
    {"name": "a large integer in an array", "reason": "integer_range",
     "text": '[1,[123456789012345678901234567890]]'},
]
canonical_json_vectors = {
    "description": "Canonical JSON takes I-JSON (RFC 7493) input (§5.3). accepted: text is a JSON text and "
                   "canonical its RFC 8785 form. refused: an implementation refuses the text and hashes or "
                   "signs nothing derived from it; reason is duplicate_member, lone_surrogate, or "
                   "integer_range (a number written without fraction or exponent whose magnitude exceeds "
                   "2^53 - 1).",
    "accepted": cj_accepted,
    "refused": cj_refused,
}

vectors = {
    "spec_version": "0.3.0",
    "status": "draft",
    "description": "ATP v0.3.0 (draft) Exchange vectors: ML-DSA-65 countersignature and GET /exchange/keys "
                   "(§11.4), system commit signature (§11.6), registration key_proof (§4.5), did:web and DID "
                   "documents, key changes and key history (§4.6), signed assessments (§9.3), proof_hash with "
                   "classification_hash and context_hash and the integrity check (§5.1, §5.5, §9.2). Every proof_hash that a "
                   "signature here covers is that of a v0.3 Proof Sketch. Keys and signatures are "
                   "base64url without padding. Seeds are the FIPS 204 "
                   "key generation seed; signatures are deterministic ML-DSA with an empty context.",
    "system": {"exchange_base_url": EXCHANGE, "system_id": SYSTEM_ID, "system_uri": SYSTEM_URI, "did": SYSTEM_DID},
    "canonical_json": canonical_json_vectors,
    "proof_hash": proof_hash_vectors,
    "countersignature": countersignature,
    "registration": registration,
    "did": {"cases": did_cases, "document": did_document},
    "key_change": key_change,
    "system_commit_signature": system_commit_signature,
    "assessment_signature": assessment_signature,
}

out = pathlib.Path(__file__).with_name("vectors_v0.3.0_exchange.json")
out.write_text(json.dumps(vectors, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"wrote {out}")
