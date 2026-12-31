"""Generate the ATP v0.2.1 interoperability test vectors (vectors_v0.2.1.json).

Run with: uv run --with rfc8785 --with base58 --with cryptography test-vectors/generate_v0.2.1.py
"""
import hashlib
import json
import pathlib
import re
from datetime import datetime, timezone

import base58
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def canonical_timestamp(s: str) -> str:
    """RFC 3339 → UTC, Z, microseconds at most, trailing zeros stripped (spec §5.3)."""
    frac = ""
    m = re.match(r"^(.*?)(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$", s)
    head, digits, zone = m.group(1), m.group(2) or "", m.group(3)
    s = head + ("." + digits[:6].ljust(6, "0") if digits else "") + zone
    dt = datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    out = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if dt.microsecond:
        frac = f"{dt.microsecond:06d}".rstrip("0")
        out += "." + frac
    return out + "Z"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


canonical_inputs = {
    "key_order_nested": '{"b":1,"a":{"z":true,"y":null,"x":[3,2,1]}}',
    "key_order_non_ascii": '{"é":1,"z":2,"A":3,"a":4}',
    "strings_unescaped_non_ascii_and_html": '{"s":"café <a&b> ünïcødé ✓"}',
    "strings_required_escapes": '{"s":"quote\\" backslash\\\\ nl\\n tab\\t ctrl\\u0001 del\\u007f"}',
    "numbers": '{"int":100,"neg":-7,"one_point_zero":1.0,"half":0.5,"small":1e-7,"large":1e21,"zero":0}',
    "whitespace_removed": '{ "a" : [ 1 , 2 ] ,\n "b" : { } , "c" : [ ] }',
    "invocation": '{"method":"query","trigger":{"source":"user_api","requester_system_uri":"https://exchange.example.com/systems/xyz","authenticated":true},"input":{"query":"Résumé of <patient> & labs?","context":{},"parameters":{"temperature":0.7,"max_tokens":512}}}',
    "outcome": '{"result":{"response":"Diagnosis: “stable”","actions":[]},"status":"success","error":null}',
    "dependencies_empty": '[]',
    "dependencies_with_evaluations": '[{"system_uri":"https://exchange.example.com/systems/lab_analyzer","task_id":"0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44","evaluations":[{"evaluation_type":"integrity","evaluation_result":"verified","evaluated_at":"2026-02-07T10:30:01.234Z"},{"evaluation_type":"quality","evaluation_policy":"internal-qa-v1","evaluation_result":"passed","evaluated_at":"2026-02-07T10:30:02Z"}]}]',
}
canonical = []
for name, text in canonical_inputs.items():
    c = rfc8785.dumps(json.loads(text))
    canonical.append({"name": name, "input": text, "canonical": c.decode("utf-8"),
                      "hash": "sha256:" + sha(c)})

timestamps = [{"input": i, "canonical": canonical_timestamp(i)} for i in [
    "2026-02-07T10:30:00.123Z",
    "2026-02-07T10:30:00.120000Z",
    "2026-02-07T10:30:00.000Z",
    "2026-02-07T10:30:00Z",
    "2026-02-07T11:30:00.123456+01:00",
    "2026-02-07T10:30:00.123456789Z",
    "2026-02-07T10:30:00.000001+00:00",
]]

proof_hash_cases = []
inv = next(c["hash"] for c in canonical if c["name"] == "invocation")
out = next(c["hash"] for c in canonical if c["name"] == "outcome")
for deps_name, ts in [("dependencies_empty", "2026-02-07T10:30:00.123Z"),
                      ("dependencies_with_evaluations", "2026-02-07T11:30:00.120000+01:00")]:
    dh = next(c["hash"] for c in canonical if c["name"] == deps_name)
    fields = {"system_uri": "https://exchange.example.com/systems/a1b2b3",
              "task_id": "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a",
              "invocation_hash": inv, "outcome_hash": out, "dependencies_hash": dh,
              "timestamp": ts}
    msg = "|".join([fields["system_uri"], fields["task_id"], inv, out, dh, canonical_timestamp(ts)])
    proof_hash_cases.append({**fields, "message": msg, "proof_hash": sha(msg.encode())})

seed = bytes(range(32))
key = Ed25519PrivateKey.from_private_bytes(seed)
pub = key.public_key().public_bytes_raw().hex()
countersignatures = []
for ph, cat in [(proof_hash_cases[0]["proof_hash"], "2026-02-07T10:30:00.41Z"),
                (proof_hash_cases[1]["proof_hash"], "2026-02-07T10:30:00Z")]:
    f = {"commit_id": "5d1c2b3a-7e8f-4a9b-8c0d-1e2f3a4b5c6d",
         "task_id": "1f0e6c58-9f3a-4d2b-8c47-5a9e2d7b6c1a",
         "system_id": "a1b2b3", "proof_hash": ph, "cataloged_at": cat}
    msg = "|".join(f.values())
    countersignatures.append({**f, "message": msg,
                              "signature": base58.b58encode(key.sign(msg.encode())).decode()})

doc = {
    "spec": "https://agenttrustprotocol.org/spec/v0.2",
    "spec_version": "0.2.1",
    "canonical_json": canonical,
    "timestamps": timestamps,
    "proof_hash": proof_hash_cases,
    "countersignature": {"algorithm": "Ed25519",
                         "private_key_seed_hex": seed.hex(),
                         "public_key_hex": pub,
                         "cases": countersignatures,
                         "negative": [
                             {"name": "tampered_proof_hash", "mutate": "proof_hash", "expect": "invalid"},
                             {"name": "tampered_cataloged_at", "mutate": "cataloged_at", "expect": "invalid"},
                             {"name": "wrong_public_key", "mutate": "public_key", "expect": "invalid"}]},
}
out_path = pathlib.Path(__file__).with_name("vectors_v0.2.1.json")
out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
print("wrote", out_path)
