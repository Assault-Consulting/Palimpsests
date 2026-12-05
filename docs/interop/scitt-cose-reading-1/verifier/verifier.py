#!/usr/bin/env python3
"""Verifier for profile aee-scitt-cose/v0.1, written from the profile text and the RFCs it cites.

Usage (contract):   verifier.py <vector-file>
    Last stdout line: {"verdict": "valid"|"invalid", "codes": [...]}; exit 0 = valid, 1 = invalid.
    A diagnostic JSON object {"stage": ..., "note": ...} is written to stderr.
Optional:           verifier.py <vector-file> --trace <trace-file>
Batch (one run):    verifier.py --batch <statements-dir> <out-dir>
    Runs this file once per vector (as a subprocess, i.e. under the contract), writes
    <out-dir>/verdicts.jsonl and <out-dir>/trace/<name>.txt.

No COSE or SCITT library is used. CBOR values are decoded with cbor2; the byte-level scan
(spans, RFC 8949 Section 4.2.1 checks, duplicate-key detection) is written here. Ed25519 is
verified with `cryptography`, SHA-256 with hashlib. The Sig_structure (RFC 9052 Section 4.4),
the header handling, the CWT claim checks and the RFC 9162 Section 2.1.3.2 arithmetic are
written here from the RFC text.
"""
import sys
import os
import json
import struct
import math
import hashlib
import datetime
import subprocess

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

PROFILE_ID = "aee-scitt-cose/v0.1"
OBS = -70001                                     # observer position label (profile 2.1)
PROFILE_LABELS = {1, 2, 3, 4, 15, 16, OBS}       # labels the profile defines for the statement (2.1 table)
TYP_VALUE = "aee-scitt-cose/v0.1"
ALG_ED25519 = -19
DEPRECATED_ALGS = {-7, -8}
LBL_RECEIPTS, LBL_VDS, LBL_VDP = 394, 395, 396
VDS_RFC9162_SHA256 = 1
PROOF_INCLUSION, PROOF_CONSISTENCY = -1, -2
REGISTERED_PROOF_TYPES = {PROOF_INCLUSION, PROOF_CONSISTENCY}   # RFC 9942 Table 3 for VDS 1


class Refuse(Exception):
    def __init__(self, stage, codes, note):
        super().__init__(note)
        self.stage = stage
        self.codes = sorted(set(codes))
        self.note = note


class CborError(Exception):
    pass


# --------------------------------------------------------------------------------------------
# CBOR byte-level scanner: spans, well-formedness, RFC 8949 Section 4.2.1 checks, duplicates.
# Values themselves are decoded with cbor2 from the spans this scanner returns.
# --------------------------------------------------------------------------------------------

class Node:
    def __init__(self, mt, start):
        self.mt = mt
        self.start = start
        self.end = None
        self.arg = None
        self.items = None      # array: list[Node]
        self.pairs = None      # map: list[(Node, Node)]
        self.child = None      # tag: Node
        self.content = None    # bstr/tstr: (start, end) of the content bytes


def _float_shortest_ok(ai, raw):
    """True if a float encoded with additional info ai (25/26/27) uses the shortest form
    that preserves the value (RFC 8949 Section 4.2.1)."""
    if ai == 25:
        return True
    if ai == 26:
        v = struct.unpack(">f", raw)[0]
        cands = ["e"]
    else:
        v = struct.unpack(">d", raw)[0]
        cands = ["e", "f"]
    for fmt in cands:
        try:
            packed = struct.pack(">" + fmt, v)
        except (OverflowError, struct.error):
            continue
        back = struct.unpack(">" + fmt, packed)[0]
        if math.isnan(v):
            return False          # a NaN has a 16-bit preferred form (0xf97e00)
        if back == v and math.copysign(1.0, back) == math.copysign(1.0, v):
            return False
    return True


def _key_identity(buf, node):
    raw = bytes(buf[node.start:node.end])
    try:
        v = cbor2.loads(raw)
        hash(v)
        return (type(v).__name__, v)
    except Exception:
        return ("raw", raw)


def _scan(buf, pos, issues, path, depth=0):
    if depth > 64:
        raise CborError("nesting too deep")
    if pos >= len(buf):
        raise CborError("truncated at %d" % pos)
    ib = buf[pos]
    mt, ai = ib >> 5, ib & 0x1F
    n = Node(mt, pos)
    p = pos + 1
    indefinite = False
    if ai < 24:
        arg = ai
    elif ai in (24, 25, 26, 27):
        ln = {24: 1, 25: 2, 26: 4, 27: 8}[ai]
        if p + ln > len(buf):
            raise CborError("truncated argument at %d" % pos)
        rawarg = bytes(buf[p:p + ln])
        arg = int.from_bytes(rawarg, "big")
        p += ln
        if mt == 7:
            if ai == 24:
                if arg < 32:
                    raise CborError("invalid simple value encoding at %d" % pos)
            elif not _float_shortest_ok(ai, rawarg):
                issues.append(("nondeterministic", "%s: float not in shortest form at %d" % (path, pos)))
        else:
            minimum = {24: 24, 25: 256, 26: 65536, 27: 2 ** 32}[ai]
            if arg < minimum:
                issues.append(("nondeterministic", "%s: argument not in shortest form at byte %d" % (path, pos)))
    elif ai == 31:
        if mt in (2, 3, 4, 5):
            indefinite = True
            issues.append(("nondeterministic", "%s: indefinite-length item at byte %d" % (path, pos)))
            arg = None
        else:
            raise CborError("unexpected break/indefinite at %d" % pos)
    else:
        raise CborError("reserved additional information %d at %d" % (ai, pos))
    n.arg = arg

    if mt in (0, 1):
        n.end = p
    elif mt in (2, 3):
        if indefinite:
            chunks_start = p
            while True:
                if p >= len(buf):
                    raise CborError("truncated indefinite string")
                if buf[p] == 0xFF:
                    p += 1
                    break
                c = _scan(buf, p, issues, path + "/chunk", depth + 1)
                if c.mt != mt:
                    raise CborError("bad chunk type in indefinite string")
                p = c.end
            n.content = (chunks_start, p - 1)
            n.end = p
        else:
            if p + arg > len(buf):
                raise CborError("truncated string at %d" % pos)
            n.content = (p, p + arg)
            if mt == 3:
                try:
                    bytes(buf[p:p + arg]).decode("utf-8")
                except UnicodeDecodeError:
                    raise CborError("invalid UTF-8 in text string at %d" % pos)
            n.end = p + arg
    elif mt == 4:
        n.items = []
        i = 0
        while True:
            if indefinite:
                if p >= len(buf):
                    raise CborError("truncated array")
                if buf[p] == 0xFF:
                    p += 1
                    break
            elif i >= arg:
                break
            c = _scan(buf, p, issues, "%s[%d]" % (path, i), depth + 1)
            n.items.append(c)
            p = c.end
            i += 1
        n.end = p
    elif mt == 5:
        n.pairs = []
        i = 0
        while True:
            if indefinite:
                if p >= len(buf):
                    raise CborError("truncated map")
                if buf[p] == 0xFF:
                    p += 1
                    break
            elif i >= arg:
                break
            k = _scan(buf, p, issues, "%s{key%d}" % (path, i), depth + 1)
            v = _scan(buf, k.end, issues, "%s{%d}" % (path, i), depth + 1)
            n.pairs.append((k, v))
            p = v.end
            i += 1
        n.end = p
        # duplicates (by value) and key order (bytewise lexicographic of the encodings)
        seen = set()
        for k, _ in n.pairs:
            ident = _key_identity(buf, k)
            if ident in seen:
                issues.append(("duplicate", "%s: duplicate map key %r" % (path, ident[1])))
            seen.add(ident)
        for (k1, _), (k2, _) in zip(n.pairs, n.pairs[1:]):
            if bytes(buf[k1.start:k1.end]) >= bytes(buf[k2.start:k2.end]):
                issues.append(("nondeterministic", "%s: map keys not in bytewise lexicographic order at byte %d" % (path, k2.start)))
    elif mt == 6:
        c = _scan(buf, p, issues, "%s<tag%d>" % (path, arg), depth + 1)
        n.child = c
        n.end = c.end
    else:  # mt 7
        n.end = p
    return n


def scan_item(buf):
    """Scan exactly one CBOR data item filling all of buf. Returns (node, issues)."""
    issues = []
    n = _scan(buf, 0, issues, "$")
    if n.end != len(buf):
        raise CborError("%d trailing bytes after the data item" % (len(buf) - n.end))
    return n, issues


def raw(buf, node):
    return bytes(buf[node.start:node.end])


def content(buf, node):
    return bytes(buf[node.content[0]:node.content[1]])


def val(buf, node):
    return cbor2.loads(raw(buf, node))


# --------------------------------------------------------------------------------------------
# Minimal CBOR encoder for the Sig_structure (RFC 9052 Section 4.4 / Section 9).
# --------------------------------------------------------------------------------------------

def _head(mt, n):
    if n < 24:
        return bytes([(mt << 5) | n])
    if n < 0x100:
        return bytes([(mt << 5) | 24, n])
    if n < 0x10000:
        return bytes([(mt << 5) | 25]) + n.to_bytes(2, "big")
    if n < 0x100000000:
        return bytes([(mt << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(mt << 5) | 27]) + n.to_bytes(8, "big")


def enc_bstr(b):
    return _head(2, len(b)) + b


def enc_tstr(s):
    b = s.encode("utf-8")
    return _head(3, len(b)) + b


def sig_structure1(protected_bytes, payload, external_aad=b""):
    """ToBeSigned for COSE_Sign1: ["Signature1", body_protected, external_aad, payload]."""
    return _head(4, 4) + enc_tstr("Signature1") + enc_bstr(protected_bytes) + enc_bstr(external_aad) + enc_bstr(payload)


# --------------------------------------------------------------------------------------------
# RFC 9162 Section 2.1.3.2
# --------------------------------------------------------------------------------------------

def sha256(b):
    return hashlib.sha256(b).digest()


def rfc9162_root_from_inclusion(entry, leaf_index, tree_size, path):
    """Returns (root, None) or (None, reason). Leaf hash per RFC 9162 Section 2.1.1:
    HASH(0x00 || entry). Node hash HASH(0x01 || left || right)."""
    if leaf_index >= tree_size:
        return None, "leaf_index %d >= tree_size %d" % (leaf_index, tree_size)
    fn = leaf_index
    sn = tree_size - 1
    r = sha256(b"\x00" + entry)
    for p in path:
        if sn == 0:
            return None, "inclusion path longer than the tree allows"
        if (fn & 1) or fn == sn:
            r = sha256(b"\x01" + p + r)
            if not (fn & 1):
                while not (fn & 1) and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            r = sha256(b"\x01" + r + p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        return None, "inclusion path shorter than the tree requires (sn=%d at end)" % sn
    return r, None


# --------------------------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------------------------

def render(v):
    if isinstance(v, (bytes, bytearray)):
        return "h'%s'" % bytes(v).hex()
    if isinstance(v, dict):
        return "{" + ", ".join("%s: %s" % (render(k), render(x)) for k, x in v.items()) + "}"
    if isinstance(v, list):
        return "[" + ", ".join(render(x) for x in v) + "]"
    if isinstance(v, cbor2.CBORTag):
        return "%d(%s)" % (v.tag, render(v.value))
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return repr(v)


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def ed25519_key(k):
    if not isinstance(k, dict) or k.get("kty") != "OKP" or k.get("crv") != "Ed25519":
        return None
    try:
        x = bytes.fromhex(k.get("x", ""))
        if len(x) != 32:
            return None
        return Ed25519PublicKey.from_public_bytes(x)
    except Exception:
        return None


def ed25519_verify(pub, sig, msg):
    try:
        pub.verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def parse_time(s):
    if not isinstance(s, str):
        raise ValueError("verificationTime is not a string")
    t = s.strip()
    if t.endswith("Z"):
        t = t[:-1] + "+00:00"
    d = datetime.datetime.fromisoformat(t)
    if d.tzinfo is None:
        raise ValueError("verificationTime has no offset")
    return d.timestamp()


def jcs_approx(obj):
    """Informational only: RFC 8785 serialization for payloads with no floats (key sort by
    UTF-16 code units, no whitespace, minimal escaping as in ECMAScript JSON.stringify)."""
    def ser(o):
        if isinstance(o, dict):
            items = sorted(o.items(), key=lambda kv: kv[0].encode("utf-16-be"))
            return "{" + ",".join(ser(k) + ":" + ser(v) for k, v in items) + "}"
        if isinstance(o, list):
            return "[" + ",".join(ser(x) for x in o) + "]"
        if isinstance(o, str):
            return json.dumps(o, ensure_ascii=False)
        if isinstance(o, bool):
            return "true" if o else "false"
        if o is None:
            return "null"
        if isinstance(o, int):
            return str(o)
        raise ValueError("float present; approximate check not applicable")
    return ser(obj).encode("utf-8")


def _no_dup_object(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError("duplicate JSON member %r" % k)
        d[k] = v
    return d


# --------------------------------------------------------------------------------------------
# Section 6 of the profile, in order.
# --------------------------------------------------------------------------------------------

def verify(vec, T):
    def tr(line=""):
        T.append(line)

    vt = vec.get("verificationTime")
    tr("profile field: %s" % render(vec.get("profile")))
    tr("verificationTime: %s" % render(vt))
    tr("detachedPayload: %s" % ("null" if vec.get("detachedPayload") is None else "present, %d hex chars" % len(vec["detachedPayload"])))

    trust = vec.get("trust") or {}
    issuers = trust.get("issuers") or []
    tss = trust.get("transparencyServices") or []
    for i, t in enumerate(issuers):
        tr("trust.issuers[%d]: iss=%s kid=%s x=%s" % (i, render(t.get("iss")), t.get("kid"), (t.get("key") or {}).get("x")))
    for i, t in enumerate(tss):
        tr("trust.transparencyServices[%d]: kid=%s x=%s" % (i, t.get("kid"), (t.get("key") or {}).get("x")))

    # ---------------- Stage 1 ----------------
    tr("")
    tr("== stage 1: tagged COSE_Sign1, protected header in RFC 8949 Section 4.2.1 encoding")
    try:
        ts = bytes.fromhex(vec["transparentStatement"])
    except Exception:
        raise Refuse(1, ["input-malformed"], "transparentStatement is not hex")
    tr("transparentStatement: %d bytes, sha256 %s" % (len(ts), sha256(ts).hex()))
    try:
        top, outer_issues = scan_item(ts)
    except CborError as e:
        raise Refuse(1, ["cose-sign1-malformed"], "outer object is not well-formed CBOR: %s" % e)
    if top.mt != 6 or top.arg != 18:
        tr("outer initial byte: 0x%02x" % ts[0])
        raise Refuse(1, ["not-tagged-cose-sign1"], "outer object is not CBOR tag 18")
    arr = top.child
    if arr.mt != 4 or len(arr.items) != 4:
        raise Refuse(1, ["cose-sign1-malformed"], "tag 18 does not hold a 4-element array")
    n_prot, n_unprot, n_payload, n_sig = arr.items
    if n_prot.mt != 2 or n_unprot.mt != 5 or n_sig.mt != 2 or not (n_payload.mt == 2 or raw(ts, n_payload) == b"\xf6"):
        raise Refuse(1, ["cose-sign1-malformed"], "COSE_Sign1 member types are wrong")
    dups = [m for kind, m in outer_issues if kind == "duplicate"]
    if dups:
        tr("duplicate keys: %s" % dups)
        raise Refuse(1, ["cose-sign1-malformed"], "duplicate map key outside the protected header (RFC 9052 Section 3)")
    prot_bytes = content(ts, n_prot)
    tr("protected header bstr: %d bytes: %s" % (len(prot_bytes), prot_bytes.hex()))
    if len(prot_bytes) == 0:
        prot = {}
        prot_node = None
    else:
        try:
            prot_node, prot_issues = scan_item(prot_bytes)
        except CborError as e:
            raise Refuse(1, ["protected-header-not-deterministic"], "protected header is not one well-formed CBOR item: %s" % e)
        if prot_node.mt != 5:
            raise Refuse(1, ["cose-sign1-malformed"], "protected header is not a map")
        tr("protected header labels in wire order: %s" % [render(val(prot_bytes, k)) for k, _ in prot_node.pairs])
        if prot_issues:
            for kind, m in prot_issues:
                tr("encoding issue (%s): %s" % (kind, m))
            raise Refuse(1, ["protected-header-not-deterministic"],
                         "protected header violates RFC 8949 Section 4.2.1: %s" % prot_issues[0][1])
        prot = cbor2.loads(prot_bytes)
    unprot = val(ts, n_unprot)
    for k, v in prot.items():
        tr("protected[%s] = %s" % (render(k), render(v)))
    for k, v in unprot.items():
        if k == LBL_RECEIPTS and isinstance(v, list):
            tr("unprotected[394] = array of %d item(s)" % len(v))
        else:
            tr("unprotected[%s] = %s" % (render(k), render(v)))
    payload_attached = n_payload.mt == 2
    tr("payload on the wire: %s" % ("attached (%d bytes)" % (n_payload.content[1] - n_payload.content[0]) if payload_attached else "nil (detached)"))
    signature = content(ts, n_sig)
    tr("signature: %s" % signature.hex())

    # ---------------- Stage 2 ----------------
    tr("")
    tr("== stage 2: crit")
    codes = []
    crit = prot.get(2)
    tr("crit: %s" % render(crit))
    if 2 in unprot:
        codes.append("critical-parameter-unprotected")
        tr("crit present in the unprotected bucket")
    if crit is None:
        if OBS in prot:
            codes.append("observer-position-not-critical")
        else:
            codes.append("observer-position-absent")
    else:
        if not isinstance(crit, list) or len(crit) == 0 or not all(is_int(c) or isinstance(c, str) for c in crit):
            codes.append("critical-parameter-unprocessable")
            tr("crit is not a non-empty array of labels (RFC 9052 Section 3.1)")
        else:
            for c in crit:
                if c not in prot:
                    codes.append("critical-parameter-unprotected")
                    tr("crit lists %s, absent from the protected bucket" % render(c))
                if c not in PROFILE_LABELS:
                    codes.append("critical-parameter-unprocessable")
                    tr("crit lists %s, a label this profile does not define" % render(c))
            if OBS in prot and OBS not in crit:
                codes.append("observer-position-not-critical")
            if OBS not in prot and OBS not in crit:
                codes.append("observer-position-absent")
    if OBS in unprot:
        tr("observer position present in the unprotected bucket")
    if codes:
        raise Refuse(2, codes, "crit check failed")

    # ---------------- Stage 3 ----------------
    tr("")
    tr("== stage 3: alg (and the remaining protected-header screen: content type, typ)")
    alg = prot.get(1)
    tr("alg: %s%s" % (render(alg), "" if 1 not in unprot else " (unprotected alg: %s)" % render(unprot.get(1))))
    tr("content type: %s" % render(prot.get(3)))
    tr("typ: %s" % render(prot.get(16)))
    codes = []
    if is_int(alg) and alg in DEPRECATED_ALGS:
        codes.append("algorithm-deprecated")
    elif not (is_int(alg) and alg == ALG_ED25519):
        codes.append("algorithm-mismatch")
    if 3 not in prot:
        codes.append("content-type-absent")
    elif not (isinstance(prot[3], str) or is_int(prot[3])):
        codes.append("content-type-malformed")
    elif prot[3] != "application/x.aee-scitt-cose-statement+cose":
        tr("content type differs from the value in the Section 2.1 table; not refused (see ambiguity log A5)")
    if prot.get(16) != TYP_VALUE:
        codes.append("typ-mismatch")
    if codes:
        raise Refuse(3, codes, "protected header screen failed at alg/content type/typ")

    # ---------------- Stage 4 ----------------
    tr("")
    tr("== stage 4: kid, payload, signature (RFC 9052 Section 4.4)")
    kid = prot.get(4)
    tr("kid: %s%s" % (render(kid), " (%r)" % kid.decode("utf-8", "replace") if isinstance(kid, bytes) else ""))
    if not isinstance(kid, bytes):
        if 4 in unprot:
            raise Refuse(4, ["kid-unprotected"], "kid is not in the protected bucket")
        raise Refuse(4, ["kid-absent"], "kid is absent")
    cands = []
    for t in issuers:
        try:
            if bytes.fromhex(t.get("kid", "")) == kid:
                cands.append(t)
        except ValueError:
            pass
    tr("trusted issuer keys matching kid: %d" % len(cands))
    if not cands:
        raise Refuse(4, ["kid-unresolved"], "kid resolves to no trusted issuer key")
    if payload_attached:
        payload = content(ts, n_payload)
        if vec.get("detachedPayload") is not None:
            tr("detachedPayload supplied although the payload is attached; attached payload used (equal: %s)"
               % (bytes.fromhex(vec["detachedPayload"]) == payload))
    else:
        if vec.get("detachedPayload") is None:
            raise Refuse(4, ["payload-absent"], "payload detached and no detachedPayload supplied")
        try:
            payload = bytes.fromhex(vec["detachedPayload"])
        except ValueError:
            raise Refuse(4, ["input-malformed"], "detachedPayload is not hex")
        tr("payload reattached from detachedPayload")
    tr("payload: %d bytes, sha256 %s" % (len(payload), sha256(payload).hex()))
    tbs = sig_structure1(prot_bytes, payload)
    tr("ToBeSigned sha256: %s" % sha256(tbs).hex())
    verified = []
    for t in cands:
        pub = ed25519_key(t.get("key"))
        ok = pub is not None and ed25519_verify(pub, signature, tbs)
        tr("  key x=%s -> %s" % ((t.get("key") or {}).get("x"), "verifies" if ok else "does not verify"))
        if ok:
            verified.append(t)
    if len(cands) > 1:
        tr("kid %s matched %d trusted keys: identifier reported as ambiguous" % (kid.hex(), len(cands)))
        print("diagnostic: kid %s is ambiguous (%d keys)" % (kid.hex(), len(cands)), file=sys.stderr)
    if len(verified) == 0:
        raise Refuse(4, ["signature-invalid"], "statement signature does not verify under any key for kid")
    if len(verified) > 1:
        raise Refuse(4, ["kid-ambiguous"], "more than one key for kid verifies")
    signer = verified[0]

    # ---------------- Stage 5 ----------------
    tr("")
    tr("== stage 5: CWT claims, subject binding, issuer binding")
    codes = []
    in_p, in_u = 15 in prot, 15 in unprot
    tr("label 15 in protected: %s; in unprotected: %s" % (in_p, in_u))
    if in_u:
        tr("unprotected CWT claims: %s" % render(unprot[15]))
    if in_p and in_u:
        raise Refuse(5, ["cwt-claims-duplicated"], "CWT Claims (15) appear in both buckets (RFC 9597 Section 2)")
    if not in_p:
        raise Refuse(5, ["cwt-claims-absent"], "CWT Claims (15) absent from the protected bucket")
    cwt = prot[15]
    if not isinstance(cwt, dict):
        raise Refuse(5, ["cwt-claims-absent"], "CWT Claims value is not a map")
    for k, v in cwt.items():
        name = {1: "iss", 2: "sub", 3: "aud", 4: "exp", 5: "nbf", 6: "iat", 7: "cti"}.get(k, "?")
        tr("cwt[%s %s] = %s" % (render(k), name, render(v)))
    iss, sub = cwt.get(1), cwt.get(2)
    if not isinstance(iss, str) or not isinstance(sub, str):
        raise Refuse(5, ["cwt-claims-absent"], "CWT Claims lack a text iss (1) or sub (2)")
    try:
        stmt = json.loads(payload.decode("utf-8"), object_pairs_hook=_no_dup_object)
        d = stmt["subject"][0]["digest"]["sha256"]
        if not isinstance(d, str):
            raise ValueError("digest.sha256 is not a string")
    except Exception as e:
        raise Refuse(5, ["payload-unreadable"], "cannot read subject[0].digest.sha256 from payload: %s" % e)
    expected_sub = "sha256:" + d.lower()
    tr("payload _type: %s; predicateType: %s" % (render(stmt.get("_type")), render(stmt.get("predicateType"))))
    tr("payload subject[0].digest.sha256: %s" % d)
    tr("recomputed sub: %s" % expected_sub)
    try:
        tr("payload RFC 8785 form (informational, integer-only approximation): %s"
           % ("canonical" if jcs_approx(stmt) == payload else "NOT byte-identical to the JCS serialization"))
    except ValueError as e:
        tr("payload RFC 8785 check not applied: %s" % e)
    if sub != expected_sub:
        codes.append("subject-digest-mismatch")
    tr("issuer identity bound to the verifying key: %s" % render(signer.get("iss")))
    if iss != signer.get("iss"):
        codes.append("issuer-identity-mismatch")
    if codes:
        raise Refuse(5, codes, "CWT claim binding failed")

    # ---------------- Stage 6 ----------------
    tr("")
    tr("== stage 6: exp / nbf against verificationTime")
    try:
        now = parse_time(vt)
    except Exception as e:
        raise Refuse(6, ["verification-time-unreadable"], "verificationTime unreadable: %s" % e)
    tr("verificationTime epoch: %s" % now)
    codes = []
    for lbl in (4, 5):
        if lbl in cwt:
            v = cwt[lbl]
            if not (is_int(v) or isinstance(v, float)) or (isinstance(v, float) and not math.isfinite(v)):
                raise Refuse(6, ["time-claim-malformed"], "claim %d is not a NumericDate" % lbl)
    if 4 in cwt:
        tr("exp %s (%s UTC)" % (cwt[4], datetime.datetime.fromtimestamp(cwt[4], datetime.timezone.utc).isoformat()))
        if now >= cwt[4]:
            codes.append("statement-expired")
    else:
        tr("exp absent")
    if 5 in cwt:
        tr("nbf %s (%s UTC)" % (cwt[5], datetime.datetime.fromtimestamp(cwt[5], datetime.timezone.utc).isoformat()))
        if now < cwt[5]:
            codes.append("statement-not-yet-valid")
    else:
        tr("nbf absent")
    if codes:
        raise Refuse(6, codes, "validity period check failed")

    # ---------------- Stage 7 ----------------
    tr("")
    tr("== stage 7: entry reconstruction and receipts")
    # entry = Transparent Statement with label 394 removed from the unprotected header,
    # all other bytes unchanged (wire form: payload as transported).
    kept = [(k, v) for k, v in n_unprot.pairs if not (is_int(val(ts, k)) and val(ts, k) == LBL_RECEIPTS)]
    new_unprot = _head(5, len(kept)) + b"".join(raw(ts, k) + raw(ts, v) for k, v in kept)
    entry = ts[:n_unprot.start] + new_unprot + ts[n_unprot.end:]
    tr("entry: %d bytes, sha256 %s" % (len(entry), sha256(entry).hex()))
    tr("leaf hash HASH(0x00||entry): %s" % sha256(b"\x00" + entry).hex())

    receipts = unprot.get(LBL_RECEIPTS)
    if LBL_RECEIPTS in prot:
        tr("label 394 present in the protected bucket; receipts are read from the unprotected bucket only")
    if receipts is None or (isinstance(receipts, list) and len(receipts) == 0):
        receipts = []
        tr("no receipts in unprotected label 394")
    elif not isinstance(receipts, list) or not all(isinstance(r, bytes) for r in receipts):
        raise Refuse(7, ["receipt-malformed"], "label 394 is not an array of bstr")

    all_codes = []
    completed = 0
    seen_roots = {}
    for i, rb in enumerate(receipts):
        rc = []
        tr("-- receipt %d: %d bytes, sha256 %s" % (i, len(rb), sha256(rb).hex()))
        try:
            rnode, riss = scan_item(rb)
        except CborError as e:
            all_codes.append("receipt-malformed")
            tr("   not well-formed CBOR: %s" % e)
            continue
        if [m for kind, m in riss if kind == "duplicate"]:
            all_codes.append("receipt-malformed")
            tr("   duplicate map key: %s" % [m for kind, m in riss if kind == "duplicate"])
            continue
        if rnode.mt != 6 or rnode.arg != 18 or rnode.child.mt != 4 or len(rnode.child.items) != 4:
            all_codes.append("receipt-malformed")
            tr("   not a tagged COSE_Sign1")
            continue
        rp, ru, rpl, rs = rnode.child.items
        if rp.mt != 2 or ru.mt != 5 or rs.mt != 2 or not (rpl.mt == 2 or raw(rb, rpl) == b"\xf6"):
            all_codes.append("receipt-malformed")
            tr("   COSE_Sign1 member types are wrong")
            continue
        rprot_bytes = content(rb, rp)
        try:
            if rprot_bytes:
                pn, piss = scan_item(rprot_bytes)
                if [m for kind, m in piss if kind == "duplicate"] or pn.mt != 5:
                    raise CborError("duplicate key or not a map")
                rprot = cbor2.loads(rprot_bytes)
            else:
                rprot = {}
        except CborError as e:
            all_codes.append("receipt-malformed")
            tr("   receipt protected header malformed: %s" % e)
            continue
        runprot = val(rb, ru)
        rsig = content(rb, rs)
        for k, v in rprot.items():
            tr("   protected[%s] = %s" % (render(k), render(v)))
        for k, v in runprot.items():
            tr("   unprotected[%s] = %s" % (render(k), render(v)))
        tr("   payload: %s" % ("attached" if rpl.mt == 2 else "nil (detached)"))
        vds = rprot.get(LBL_VDS)
        tr("   vds: %s" % render(vds))
        if LBL_VDS not in rprot:
            rc.append("receipt-vds-absent")
        elif not (is_int(vds) and vds == VDS_RFC9162_SHA256):
            rc.append("receipt-vds-unregistered")
        if rc:
            all_codes += rc
            continue
        vdp = runprot.get(LBL_VDP)
        if not isinstance(vdp, dict) or len(vdp) == 0:
            tr("   vdp (396): %s" % ("absent" if vdp is None else render(vdp)))
            all_codes.append("inclusion-proof-absent")
            continue
        ptypes = list(vdp.keys())
        tr("   proof types present: %s" % ptypes)
        if PROOF_INCLUSION not in vdp:
            if PROOF_CONSISTENCY in vdp:
                all_codes.append("receipt-not-of-inclusion")
            else:
                all_codes.append("receipt-proof-type-unsupported")
            continue
        if any(p not in REGISTERED_PROOF_TYPES for p in ptypes):
            all_codes.append("receipt-proof-type-unsupported")
            continue
        proofs = vdp[PROOF_INCLUSION]
        if not isinstance(proofs, list) or len(proofs) == 0 or not all(isinstance(p, bytes) for p in proofs):
            all_codes.append("inclusion-proof-malformed")
            tr("   inclusion proofs (-1) not a non-empty array of bstr")
            continue
        roots = []
        bad = None
        for j, pb in enumerate(proofs):
            try:
                pnode, piss = scan_item(pb)
                if [m for kind, m in piss if kind == "duplicate"]:
                    raise CborError("duplicate key")
                pc = cbor2.loads(pb)
            except (CborError, Exception) as e:
                bad = ("inclusion-proof-malformed", "proof %d not well-formed: %s" % (j, e))
                break
            if (not isinstance(pc, list) or len(pc) != 3 or not is_int(pc[0]) or not is_int(pc[1])
                    or pc[0] < 0 or pc[1] < 0 or not isinstance(pc[2], list)
                    or not all(isinstance(h, bytes) for h in pc[2])):
                bad = ("inclusion-proof-malformed", "proof %d is not [tree_size, leaf_index, [+bstr]]" % j)
                break
            tsz, li, path = pc
            tr("   proof %d: type -1 (inclusion), tree_size %d, leaf_index %d, path length %d" % (j, tsz, li, len(path)))
            for h in path:
                tr("      path %s" % h.hex())
            if any(len(h) != 32 for h in path):
                bad = ("inclusion-proof-unapplicable", "proof %d has a path element that is not 32 bytes" % j)
                break
            root, why = rfc9162_root_from_inclusion(entry, li, tsz, path)
            if root is None:
                tr("   proof %d: %s" % (j, why))
                bad = ("inclusion-proof-unapplicable", why)
                break
            tr("   proof %d: recomputed root %s" % (j, root.hex()))
            roots.append((tsz, root))
        if bad:
            all_codes.append(bad[0])
            continue
        ralg = rprot.get(1)
        tr("   alg: %s" % render(ralg))
        if not (is_int(ralg) and ralg == ALG_ED25519):
            all_codes.append("receipt-algorithm-mismatch")
            continue
        if rpl.mt == 2:
            tr("   receipt payload attached: %s" % content(rb, rpl).hex())
            all_codes.append("receipt-payload-not-detached")
            continue
        rkid = rprot.get(4)
        tr("   kid: %s%s" % (render(rkid), " (%r)" % rkid.decode("utf-8", "replace") if isinstance(rkid, bytes) else ""))
        if not isinstance(rkid, bytes):
            all_codes.append("receipt-kid-absent")
            continue
        tcands = []
        for t in tss:
            try:
                if bytes.fromhex(t.get("kid", "")) == rkid:
                    tcands.append(t)
            except ValueError:
                pass
        if not tcands:
            all_codes.append("receipt-key-untrusted")
            tr("   kid resolves to no trusted transparency-service key")
            continue
        if len(tcands) > 1:
            tr("   kid %s matched %d transparency-service keys: identifier reported as ambiguous" % (rkid.hex(), len(tcands)))
        sig_ok = True
        for (tsz, root) in roots:
            rtbs = sig_structure1(rprot_bytes, root)
            ver = [t for t in tcands if (lambda pub: pub is not None and ed25519_verify(pub, rsig, rtbs))(ed25519_key(t.get("key")))]
            tr("   signature over recomputed root %s: %d key(s) verify" % (root.hex(), len(ver)))
            if len(ver) == 0:
                all_codes.append("receipt-root-divergence")
                sig_ok = False
                break
            if len(ver) > 1:
                all_codes.append("receipt-kid-ambiguous")
                sig_ok = False
                break
        if not sig_ok:
            continue
        completed += 1
        tr("   receipt %d completed stage 7" % i)
        for (tsz, root) in roots:
            key = (rkid, tsz)
            seen_roots.setdefault(key, set()).add(root)
    for (rkid, tsz), rs_ in seen_roots.items():
        if len(rs_) > 1:
            tr("note: %d verified receipts from kid %s at tree size %d carry different roots (%s); "
               "not refused under this reading (ambiguity log A11)" % (len(rs_), rkid.hex(), tsz, ", ".join(r.hex() for r in rs_)))
    if all_codes:
        raise Refuse(7, all_codes, "receipt check failed")

    # ---------------- Stage 8 ----------------
    tr("")
    tr("== stage 8: at least one receipt, then the observer position")
    tr("receipts completing stage 7: %d" % completed)
    if completed < 1:
        raise Refuse(8, ["inclusion-proof-absent"], "no receipt completed stage 7")
    op = prot.get(OBS)
    tr("observer position: %s" % render(op))
    if (not isinstance(op, dict) or not isinstance(op.get("vantage"), str)
            or not isinstance(op.get("observedFrom"), str) or not isinstance(op.get("reachableByObserved"), bool)):
        raise Refuse(8, ["observer-position-malformed"], "observer position lacks vantage/observedFrom/reachableByObserved")
    note = "accepted; %d receipt(s) verified; reachableByObserved=%s%s" % (
        completed, str(op["reachableByObserved"]).lower(),
        " (self-report)" if op["reachableByObserved"] else "")
    return 8, note


def run_one(path, trace_path=None):
    T = []
    try:
        with open(path, "rb") as f:
            vec = json.loads(f.read().decode("utf-8"))
        stage, note = verify(vec, T)
        verdict, codes = "valid", []
    except Refuse as r:
        stage, note, verdict, codes = r.stage, r.note, "invalid", r.codes
        T.append("")
        T.append("REFUSED at stage %d: %s -> %s" % (r.stage, r.note, r.codes))
    except Exception as e:  # a stage that cannot be evaluated is a refusal (profile Section 6)
        stage, note, verdict, codes = 0, "unexpected error: %s: %s" % (type(e).__name__, e), "invalid", ["verifier-could-not-evaluate"]
        T.append("ERROR: %s" % note)
    T.append("")
    T.append("verdict: %s codes: %s stage: %s" % (verdict, codes, stage))
    if trace_path:
        with open(trace_path, "w", encoding="utf-8") as f:
            f.write("\n".join(T) + "\n")
    print(json.dumps({"stage": str(stage), "note": note}), file=sys.stderr)
    print(json.dumps({"verdict": verdict, "codes": codes}))
    return 0 if verdict == "valid" else 1


def batch(stmt_dir, out_dir):
    os.makedirs(os.path.join(out_dir, "trace"), exist_ok=True)
    lines = []
    for name in sorted(os.listdir(stmt_dir)):
        if not name.endswith(".json"):
            continue
        base = name[:-5]
        tpath = os.path.join(out_dir, "trace", base + ".txt")
        p = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), os.path.join(stmt_dir, name), "--trace", tpath],
                           capture_output=True, text=True)
        last = p.stdout.strip().splitlines()[-1]
        ans = json.loads(last)
        diag = json.loads(p.stderr.strip().splitlines()[-1])
        lines.append(json.dumps({"file": name, "verdict": ans["verdict"], "codes": ans["codes"], "exit": p.returncode,
                                 "stage": diag["stage"], "note": diag["note"]}, ensure_ascii=False))
    with open(os.path.join(out_dir, "verdicts.jsonl"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) == 3 and a[0] == "--batch":
        batch(a[1], a[2])
        sys.exit(0)
    if len(a) == 1:
        sys.exit(run_one(a[0]))
    if len(a) == 3 and a[1] == "--trace":
        sys.exit(run_one(a[0], a[2]))
    print("usage: verifier.py <vector-file> [--trace <file>] | --batch <dir> <out-dir>", file=sys.stderr)
    sys.exit(2)
