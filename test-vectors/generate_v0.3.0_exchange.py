"""Generate the ATP v0.3.0 (draft) Exchange test vectors (vectors_v0.3.0_exchange.json).

Covers the Exchange side of v0.3: the ML-DSA-65 commit countersignature and the
keys published at GET /exchange/keys (§11.4), the system commit signature (§11.6),
registration keys with key_proof (§4.5), and did:web identifiers and DID documents
(§4.6), and key changes with POST /systems/{id}/keys (§4.6). Keys come from fixed FIPS 204 seeds; signatures use deterministic ML-DSA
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


def proof_hash(system_uri, task_id, inv, out, deps, ts) -> str:
    msg = "|".join([system_uri, task_id, inv, out, deps, canonical_timestamp(ts)])
    return hashlib.sha256(msg.encode("utf-8")).hexdigest()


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
PROOF_HASH = proof_hash(SYSTEM_URI, TASK_ID, INV, OUT, DEPS_EMPTY, "2026-12-07T10:30:00.123Z")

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
        "dependencies_hash": DEPS_EMPTY, "timestamp": "2026-12-07T10:30:00.123Z",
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

vectors = {
    "spec_version": "0.3.0",
    "status": "draft",
    "description": "ATP v0.3.0 (draft) Exchange vectors: ML-DSA-65 countersignature and GET /exchange/keys "
                   "(§11.4), system commit signature (§11.6), registration key_proof (§4.5), did:web and DID "
                   "documents, key changes and key history (§4.6). Keys and signatures are base64url without padding. Seeds are the FIPS 204 "
                   "key generation seed; signatures are deterministic ML-DSA with an empty context.",
    "system": {"exchange_base_url": EXCHANGE, "system_id": SYSTEM_ID, "system_uri": SYSTEM_URI, "did": SYSTEM_DID},
    "countersignature": countersignature,
    "registration": registration,
    "did": {"cases": did_cases, "document": did_document},
    "key_change": key_change,
    "system_commit_signature": system_commit_signature,
}

out = pathlib.Path(__file__).with_name("vectors_v0.3.0_exchange.json")
out.write_text(json.dumps(vectors, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"wrote {out}")
