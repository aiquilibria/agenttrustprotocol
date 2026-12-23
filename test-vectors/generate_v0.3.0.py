"""Generate the ATP v0.3.0 (draft) interoperability test vectors (vectors_v0.3.0.json).

Covers identity and delegation: ML-DSA-65 keys from fixed seeds and their JOSE AKP
JWKs (§4.6, §13.3), the registration key_proof (§4.5), the system commit signature
(§11.6), and the UCAN 1.0 delegation chain of Appendix A (Construct → agent →
subagent) with the signed request that exercises it (§7.5, §7.6): DAG-CBOR bytes,
varsig headers, signatures, and CIDs, plus negative cases for each step of the chain
verification (§9.4) and for the receiver checks of §7.5.

This generator is independent of any ATP SDK: DAG-CBOR comes from the `dag-cbor`
package, CIDs from `multiformats`, ML-DSA from `dilithium-py` (a pure FIPS 204
implementation), and canonical JSON from `rfc8785`. Signatures are deterministic
ML-DSA (FIPS 204 with rnd = 32 zero bytes) with an empty context string, so every
byte reproduces; implementations MAY sign hedged, and verifiers only verify.

The ML-DSA varsig headers are provisional (§7.5 note): Varsig v1 (0x34 0x01), the
public key multicodec as the single algorithm segment (mldsa-65-pub 0x1211,
mldsa-87-pub 0x1212), and DAG-CBOR (0x71) — the codes used by the Rust pq-ucan crate
(docs/wire-format.md) and the Go ucantone library (varsig/algorithm/mldsa).

Run with:
    uv run --with dilithium-py --with dag-cbor --with multiformats --with rfc8785 \\
        test-vectors/generate_v0.3.0.py
"""
import base64
import hashlib
import json
import pathlib
from datetime import datetime, timezone

import dag_cbor
import rfc8785
from dilithium_py.ml_dsa import ML_DSA_65
from multiformats import CID, multihash, varint

EXCHANGE = "https://exchange.example.com"
VALID_FROM = "2026-01-01T00:00:00Z"

# Appendix A: identifiers and times.
R = "9b2e6f40-1c3d-4e5f-8a7b-6c5d4e3f2a10"  # the Construct's Task
A_TASK = "0b6d2e91-4c8f-4c1a-9e57-3f2a8d1b7c44"  # the agent's Task
S_TASK = "7c3b2a10-5e4d-4f6a-b8c9-1d2e3f4a5b6c"  # the subagent's Task
ROOT_EXP, ONWARD_EXP = 1796400000, 1796390000
IAT, EXP = 1796385000, 1796385300
NOW = IAT + 5
IAT_RFC3339 = datetime.fromtimestamp(IAT, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
COMPROMISED = datetime.fromtimestamp(IAT - 600, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
# The MCP binding of §7.5: cmd is the server's command; args are {name, arguments}.
CMD = "/crm"
TOOL = "contacts.search"
ARGUMENTS = {"query": "account:4411", "limit": 20, "region": "EU", "fields": ["name", "email"]}
ARGS = {"name": TOOL, "arguments": ARGUMENTS}


def with_arguments(**changes) -> dict:
    """ARGS with members of its arguments changed."""
    return {"name": TOOL, "arguments": {**ARGUMENTS, **changes}}

VARSIG_ML_DSA_65 = bytes([0x34, 0x01]) + varint.encode(0x1211) + bytes([0x71])
VARSIG_ML_DSA_87 = bytes([0x34, 0x01]) + varint.encode(0x1212) + bytes([0x71])


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def did_of(system_id: str) -> str:
    return f"did:web:exchange.example.com:systems:{system_id}"


def nonce(label: str) -> bytes:
    """A fixed 12-byte nonce (UCAN recommends 12 random bytes)."""
    return hashlib.sha256(label.encode()).digest()[:12]


class Key:
    def __init__(self, name: str, system_id: str | None, seed: bytes, kid: str = "k1"):
        self.name, self.seed, self.kid = name, seed, kid
        self.pk, self.sk = ML_DSA_65.key_derive(seed)
        self.system_id = system_id
        self.did = did_of(system_id) if system_id else None

    def sign(self, message: bytes) -> bytes:
        return ML_DSA_65.sign(self.sk, message, deterministic=True)

    def jwk(self, private: bool = False) -> dict:
        k = {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64url(self.pk), "kid": self.kid}
        if private:
            k["priv"] = b64url(self.seed)
        return k

    def registration_entry(self) -> dict:
        return {"kid": self.kid, "alg": "ML-DSA-65", "public_key": b64url(self.pk)}

    def describe(self) -> dict:
        out = {"seed_hex": self.seed.hex(), "kid": self.kid, "alg": "ML-DSA-65",
               "jwk": self.jwk(), "jwk_private": self.jwk(private=True),
               "public_key_sha256": hashlib.sha256(self.pk).hexdigest()}
        if self.did:
            out = {"system_uri": f"{EXCHANGE}/systems/{self.system_id}", "did": self.did, **out}
        return out


CONSTRUCT = Key("construct", "c0ffee", bytes([0xC0] * 32))
AGENT = Key("agent", "a1b2b3", bytes([0x42] * 32))  # the system key of vectors_v0.3.0_exchange
SUBAGENT = Key("subagent", "5e7f9a", bytes([0x5E] * 32))
EXCHANGE_KEY = Key("exchange", None, bytes(range(32)), kid="exchange-2026-12")
ROGUE = Key("unregistered", None, bytes([0x99] * 32))


# ---------------------------------------------------------------------------
# DAG-CBOR envelopes (UCAN 1.0)
# ---------------------------------------------------------------------------


def cid_of(data: bytes) -> CID:
    return CID("base58btc", 1, "dag-cbor", multihash.digest(data, "sha2-256"))


def dag_json(value):
    """The DAG-JSON form of a value, for readability (bytes and links as DAG-JSON kinds)."""
    if isinstance(value, bytes):
        return {"/": {"bytes": base64.b64encode(value).rstrip(b"=").decode()}}
    if isinstance(value, CID):
        return {"/": str(value)}
    if isinstance(value, list):
        return [dag_json(v) for v in value]
    if isinstance(value, dict):
        return {k: dag_json(v) for k, v in value.items()}
    return value


def envelope(key: Key, tag: str, payload: dict) -> dict:
    sig_payload = {"h": VARSIG_ML_DSA_65, tag: payload}
    signed = dag_cbor.encode(sig_payload)
    signature = key.sign(signed)
    env = dag_cbor.encode([signature, sig_payload])
    cid = cid_of(env)
    return {
        "tag": tag,
        "payload": dag_json(payload),
        "sig_payload_hex": signed.hex(),
        "signature": b64url(signature),
        "envelope_hex": env.hex(),
        "envelope": b64url(env),
        "cid": str(cid),
        "_cid": cid,
    }


def delegation(key: Key, *, iss, aud, sub, cmd, pol, exp, meta, label, nbf=None) -> dict:
    payload = {"iss": iss, "aud": aud, "sub": sub, "cmd": cmd, "pol": pol,
               "nonce": nonce(label), "exp": exp}
    if nbf is not None:
        payload["nbf"] = nbf
    if meta:
        payload["meta"] = meta
    return envelope(key, "ucan/dlg@1.0.0", payload)


def invocation(key: Key, *, iss, sub, cmd, args, prf, iat, exp, meta, label, aud=None) -> dict:
    payload = {"iss": iss, "sub": sub, "cmd": cmd, "args": args,
               "prf": [p["_cid"] for p in prf], "nonce": nonce(label), "exp": exp, "iat": iat}
    if aud is not None and aud != sub:  # UCAN Invocation: aud omitted when it is sub
        payload["aud"] = aud
    if meta:
        payload["meta"] = meta
    return envelope(key, "ucan/inv@1.0.0", payload)


# Appendix A: the Construct limits the agent to the contact tools and EU records; the agent
# narrows its onward delegation to one tool.
ROOT_POL = [["like", ".name", "contacts.*"],
            ["==", ".arguments.region", "EU"], ["<=", ".arguments.limit", 100],
            ["all", ".arguments.fields", ["!=", ".", "ssn"]]]
ONWARD_POL = [["==", ".name", TOOL], ["<=", ".arguments.limit", 20],
              ["like", ".arguments.query", "account:*"]]
ROOT_META = {"atp": {"root_task_id": R, "issuer_task_id": R, "max_depth": 2}}
ONWARD_META = {"atp": {"root_task_id": R, "issuer_task_id": A_TASK}}
CALL_META = {"atp": {"caller_task_id": S_TASK, "root_task_id": R}}


def root(**o):
    key = o.pop("key", CONSTRUCT)
    f = dict(iss=CONSTRUCT.did, aud=AGENT.did, sub=CONSTRUCT.did, cmd=CMD, pol=ROOT_POL,
             exp=ROOT_EXP, meta=ROOT_META, label="root")
    f.update(o)
    return delegation(key, **f)


def onward(**o):
    key = o.pop("key", AGENT)
    f = dict(iss=AGENT.did, aud=SUBAGENT.did, sub=CONSTRUCT.did, cmd=CMD, pol=ONWARD_POL,
             exp=ONWARD_EXP, meta=ONWARD_META, label="onward")
    f.update(o)
    return delegation(key, **f)


def call(chain, **o):
    key = o.pop("key", SUBAGENT)
    f = dict(iss=SUBAGENT.did, sub=CONSTRUCT.did, aud=CONSTRUCT.did, cmd=CMD, args=ARGS,
             prf=chain, iat=IAT, exp=EXP, meta=CALL_META, label="call")
    f.update(o)
    return invocation(key, **f)


def public(token: dict) -> dict:
    return {k: v for k, v in token.items() if not k.startswith("_")}


ROOT = root()
ONWARD = onward()
CHAIN = [ROOT, ONWARD]
CALL = call(CHAIN)
CHALLENGE = invocation(
    AGENT, iss=AGENT.did, sub=SUBAGENT.did, aud=SUBAGENT.did, cmd="/atp/challenge",
    args={"task_id": S_TASK}, prf=[], iat=IAT, exp=EXP,
    meta={"atp": {"caller_task_id": A_TASK}}, label="challenge",
)


def registry_entry(key: Key, type_: str, **validity) -> dict:
    return {"type": type_, "keys": [{**key.registration_entry(), "valid_from": VALID_FROM,
                                     **validity}]}


REGISTRY = {
    CONSTRUCT.did: registry_entry(CONSTRUCT, "construct"),
    AGENT.did: registry_entry(AGENT, "agent"),
    SUBAGENT.did: registry_entry(SUBAGENT, "agent"),
}


def case(name, expect, tokens_chain, inv, *, args=ARGS, now=NOW, registry_patch=None,
         receiver=CONSTRUCT.did, replay=False, describe="", requirement=None):
    return {
        "name": name,
        "description": describe,
        **({"requirement": requirement} if requirement else {}),
        "expect": expect,
        "receiver": receiver,
        "now": now,
        "delegations": [t["envelope"] for t in tokens_chain],
        "invocation": inv["envelope"],
        "args": args,
        **({"registry_patch": registry_patch} if registry_patch else {}),
        **({"replay": True} if replay else {}),
    }


negative = []

# §9.4 step 1: each D_i signed by a key of its iss valid at its issuance.
forged = onward(key=ROGUE)
negative.append(case("step1_delegation_signed_by_unregistered_key", {"step": 1},
                     [ROOT, forged], call([ROOT, forged]),
                     describe="The onward delegation is signed by a key the agent never registered."))
negative.append(case(
    "step1_delegation_key_compromised_before_iat", {"step": 1}, CHAIN, CALL,
    registry_patch={AGENT.did: registry_entry(AGENT, "agent", compromised_since=COMPROMISED)},
    describe=f"The agent's key was revoked as compromised at {COMPROMISED}, before the "
             f"request's iat ({IAT_RFC3339}); its delegation no longer verifies."))

# Step 2: rooted in a registered Construct; one subject.
r2 = root(sub=AGENT.did)
o2 = onward(sub=AGENT.did)
negative.append(case("step2_root_iss_is_not_sub", {"step": 2}, [r2, o2],
                     call([r2, o2], sub=AGENT.did, aud=CONSTRUCT.did),
                     describe="D_1.sub is the agent, not the Construct that issued it."))
negative.append(case(
    "step2_root_is_not_a_construct", {"step": 2}, CHAIN, CALL,
    registry_patch={CONSTRUCT.did: registry_entry(CONSTRUCT, "agent")},
    describe="The root issuer is registered as an agent, not a Construct."))

# Step 3: links connect.
o3 = onward(aud=did_of("dead00"))
negative.append(case("step3_last_audience_is_not_the_caller", {"step": 3}, [ROOT, o3],
                     call([ROOT, o3]),
                     describe="The onward delegation names another audience than the caller."))

# Step 4: commands narrow.
negative.append(case("step4_command_outside_the_chain", {"step": 4}, CHAIN,
                     call(CHAIN, cmd="/erp"),
                     describe="The request's cmd /erp names another server than the delegated "
                              "/crm."))
o4 = onward(cmd="/")
negative.append(case("step4_onward_delegation_widens", {"step": 4}, [ROOT, o4], call([ROOT, o4]),
                     describe="The onward delegation's cmd / (every attached server) is wider "
                              "than its parent's /crm."))

# Step 5: time.
r5 = root(exp=IAT - 1)
o5 = onward(exp=IAT - 1)
negative.append(case("step5_request_after_expiry", {"step": 5}, [r5, o5], call([r5, o5]),
                     describe="Both delegations expired before the request's iat."))
o5b = onward(exp=ROOT_EXP + 1)
negative.append(case("step5_onward_outlives_parent", {"step": 5}, [ROOT, o5b],
                     call([ROOT, o5b]),
                     describe="The onward delegation expires after its parent."))
r5c = root(nbf=IAT + 10)
negative.append(case("step5_root_not_yet_valid", {"step": 5}, [r5c, onward()],
                     call([r5c, onward()]),
                     describe="The root delegation's nbf is after the request's iat."))

# Step 6: policy.
args6 = with_arguments(limit=50)
negative.append(case("step6_args_outside_onward_policy", {"step": 6}, CHAIN,
                     call(CHAIN, args=args6), args=args6,
                     describe=".arguments.limit 50 satisfies the Construct's <= 100 but not the "
                              "agent's <= 20."))
args6b = with_arguments(fields=["name", "ssn"])
negative.append(case("step6_args_outside_root_policy", {"step": 6}, CHAIN,
                     call(CHAIN, args=args6b), args=args6b,
                     describe=".arguments.fields contains ssn, which the Construct's policy "
                              "forbids."))
args6c = {"name": "contacts.list", "arguments": ARGUMENTS}
negative.append(case("step6_tool_outside_onward_policy", {"step": 6}, CHAIN,
                     call(CHAIN, args=args6c), args=args6c,
                     describe=".name contacts.list matches the Construct's contacts.* but not the "
                              "agent's == contacts.search."))

# Step 7: one root Task.
negative.append(case("step7_request_names_another_root_task", {"step": 7}, CHAIN,
                     call(CHAIN, meta={"atp": {"caller_task_id": S_TASK, "root_task_id": A_TASK}}),
                     describe="meta.atp.root_task_id of the request is not the chain's."))
r7 = root(meta={"atp": {"root_task_id": R, "issuer_task_id": A_TASK, "max_depth": 2}})
negative.append(case("step7_root_issuer_task_is_not_root_task", {"step": 7}, [r7, onward()],
                     call([r7, onward()]),
                     describe="D_1.meta.atp.issuer_task_id differs from root_task_id."))

# Step 8: depth.
r8 = root(meta={"atp": {"root_task_id": R, "issuer_task_id": R, "max_depth": 1}})
negative.append(case("step8_chain_longer_than_max_depth", {"step": 8}, [r8, onward()],
                     call([r8, onward()]),
                     describe="Two delegations exceed the Construct's max_depth 1."))

# §7.5 receiver checks.
negative.append(case("check1_request_signed_by_unregistered_key", {"check": "signature"}, CHAIN,
                     call(CHAIN, key=ROGUE),
                     describe="The request is signed by a key the subagent never registered."))
negative.append(case("check1_sender_not_registered", {"check": "signature", "code": -32003},
                     CHAIN, call(CHAIN, key=ROGUE, iss=did_of("ffffff")),
                     describe="iss is not a registered system."))
negative.append(case("check2_addressed_to_another_system", {"check": "audience"}, CHAIN,
                     call(CHAIN, aud=AGENT.did),
                     describe="aud is the agent, not the receiving Construct."))
negative.append(case("check3_expired", {"check": "time"}, CHAIN, CALL, now=EXP + 61,
                     describe="exp passed more than 60 seconds ago."))
negative.append(case("check3_issued_in_the_future", {"check": "time"}, CHAIN, CALL,
                     now=IAT - 61, describe="iat is more than 60 seconds ahead of the receiver."))
negative.append(case("check3_lifetime_over_300_seconds", {"check": "time"}, CHAIN,
                     call(CHAIN, exp=IAT + 600), requirement="SHOULD",
                     describe="exp is 600 seconds after iat. §7.5 check 3: a receiver SHOULD "
                              "refuse a request whose exp is more than 300 seconds after its iat; "
                              "a receiver that does not follow the recommendation may accept it."))
negative.append(case("check4_nonce_replayed", {"check": "nonce"}, CHAIN, CALL, replay=True,
                     describe="The same request presented a second time before exp."))
negative.append(case("check5_args_do_not_match_request", {"check": "args"}, CHAIN, CALL,
                     args=with_arguments(limit=19),
                     describe="The request as received differs from the signed args."))
negative.append(case("caller_task_id_missing", {"check": "caller_task_id"}, CHAIN,
                     call(CHAIN, meta={"atp": {"root_task_id": R}}),
                     describe="A delegated call carries meta.atp.caller_task_id (§7.2)."))
negative.append(case("missing_delegation", {"step": 1}, [ROOT], CALL,
                     describe="A CID in prf names a delegation that was not presented."))


# ---------------------------------------------------------------------------
# Registration and commit signature (§4.5, §11.6)
# ---------------------------------------------------------------------------

registration_request = {
    "name": "Medical Analysis Agent",
    "type": "agent",
    "url": "https://medical-agent.example.com",
    "proof_ttl_seconds": 7776000,
    "keys": [AGENT.registration_entry()],
}
KEY_PROOF_PREFIX = b"atp-key-proof|"
reg_canonical = rfc8785.dumps(registration_request)
registration = {
    "description": "key_proof: a signature by each key over UTF-8(\"atp-key-proof|\") followed by "
                   "the RFC 8785 canonical JSON of the request without key_proof (spec §4.5).",
    "request_without_key_proof": registration_request,
    "canonical": reg_canonical.decode("utf-8"),
    "message": (KEY_PROOF_PREFIX + reg_canonical).decode("utf-8"),
    "key_proof": [{"kid": "k1", "sig": b64url(AGENT.sign(KEY_PROOF_PREFIX + reg_canonical))}],
}

# Key change (§4.6): the agent adds k2 and retires k1, authorized by k1 and proven by k2.
AGENT_K2 = Key("agent-k2", "a1b2b3", bytes([0x43] * 32), kid="k2")
change_request = {
    "iat": "2026-12-03T10:00:00Z",
    "keys": [AGENT_K2.registration_entry()],
    "retire": [{"kid": "k1", "valid_until": "2026-12-10T00:00:00Z"}],
}
change_message = KEY_PROOF_PREFIX + rfc8785.dumps(change_request)
key_change = {
    "description": "POST /systems/{id}/keys: key_proof by a currently valid key (authorization) "
                   "and by each new key (possession), over the same message (spec §4.6).",
    "new_key": AGENT_K2.describe(),
    "request_without_key_proof": change_request,
    "message": change_message.decode("utf-8"),
    "key_proof": [{"kid": "k1", "sig": b64url(AGENT.sign(change_message))},
                  {"kid": "k2", "sig": b64url(AGENT_K2.sign(change_message))}],
}

# The proof_hash of the v0.3 Proof Sketch of the §5.1 example, with classification_hash as its
# last term (§5.5): the first case of proof_hash in vectors_v0.3.0_exchange.json.
PROOF_HASH = "382703ab33b2e6857b7a5f96b25a2e0cdea074dd6116792f2ca3507e0c4a8a3f"
commit_message = ("atp-commit|" + PROOF_HASH).encode("utf-8")
commit_signature = {
    "description": "The committing system signs UTF-8(\"atp-commit|\" + proof_hash) with a "
                   "registered key (spec §11.6).",
    "system_did": AGENT.did,
    "proof_hash": PROOF_HASH,
    "message": commit_message.decode(),
    "system_signature": {"kid": AGENT.did + "#k1", "alg": "ML-DSA-65",
                         "sig": b64url(AGENT.sign(commit_message))},
}


doc = {
    "spec": "https://agenttrustprotocol.org/spec/v0.3",
    "spec_version": "0.3.0",
    "status": "draft",
    "description": "ATP v0.3.0 (draft) identity and delegation vectors: ML-DSA-65 keys and JOSE "
                   "AKP JWKs (§4.6, §13.3), registration key_proof (§4.5), system commit "
                   "signature (§11.6), and the UCAN 1.0 delegation chain of Appendix A with "
                   "its signed request (§7.5, §7.6, §9.4).",
    "conventions": {
        "signing": "Deterministic ML-DSA-65 (FIPS 204, rnd = 32 zero bytes), empty context. "
                   "Verifiers accept hedged signatures equally.",
        "encoding": "Keys, signatures, and envelopes are base64url without padding; hex fields "
                    "are lowercase. UCAN payloads are shown as DAG-JSON; the signed bytes are "
                    "sig_payload_hex and the envelope bytes envelope_hex (DAG-CBOR).",
        "seeds": "seed_hex is the FIPS 204 key generation seed (xi); priv in jwk_private is "
                 "that seed, per the IETF JOSE/COSE ML-DSA draft.",
        "nonces": "UCAN nonces are the first 12 bytes of SHA-256 of a label.",
        "varsig": {"ML-DSA-65": VARSIG_ML_DSA_65.hex(), "ML-DSA-87": VARSIG_ML_DSA_87.hex(),
                   "status": "provisional: Varsig v1, public key multicodec, DAG-CBOR",
                   "sources": ["https://github.com/ekayana-labs/pq-ucan (docs/wire-format.md)",
                               "https://github.com/fil-forge/ucantone (varsig/algorithm/mldsa)"]},
        "cid": "CIDv1, dag-cbor (0x71), sha2-256, base58btc (z…), of the whole envelope.",
        "key_validity_for_delegations": "UCAN delegations carry no iat; their keys are checked "
                                        "at the request's iat.",
        "binding": "The delegated call is an MCP tools/call on the Construct's endpoint /mcp/crm "
                   "(§4.3, §7.5): cmd is the server's command /crm, args are exactly "
                   "{name, arguments}, and policies select .name and .arguments.* (§7.6, "
                   "Appendix A). A Challenge's args are {task_id} (§12.2).",
        "requirement": "A negative case tests a MUST of the specification unless it carries "
                       "requirement \"SHOULD\": it then tests recommended behavior, which a "
                       "conforming receiver may decline to follow.",
    },
    "keys": {k.name: k.describe() for k in (CONSTRUCT, AGENT, SUBAGENT, EXCHANGE_KEY)},
    "registration": registration,
    "key_change": key_change,
    "system_commit_signature": commit_signature,
    "ucan": {
        "registry": REGISTRY,
        "receiver": CONSTRUCT.did,
        "now": NOW,
        "delegations": [public(ROOT), public(ONWARD)],
        "invocation": {**public(CALL), "args": ARGS},
        "challenge": {**public(CHALLENGE), "receiver": SUBAGENT.did, "args": {"task_id": S_TASK},
                      "description": "atp.challenge from the agent to the subagent (§10, §12.2)."},
    },
    "negative": negative,
}

out_path = pathlib.Path(__file__).with_name("vectors_v0.3.0.json")
out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
print("wrote", out_path, len(negative), "negative cases")
