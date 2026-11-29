# SPDX-FileCopyrightText: Assault Consulting
# SPDX-License-Identifier: CC0-1.0
"""Generate the keyed payload digest vectors of the inference profile (§12).

The keyed digest is one step past the digest of §11::

    info  = "PALA-1/inference/payload-key" || seq (u64 LE) || boot_id (16)
            || record_type (u16 LE)
    k     = HMAC-SHA-256(K, info || 0x01)
    keyed = HMAC-SHA-256(k, SHA-256(JCS(value)))

So this generator needs no canonicalizer and nothing of the package: it
reads the digests of ``payload-digest-vectors.json`` as they stand and
uses ``hmac`` and ``hashlib`` only. The four values it adds are written
here in their canonical form already, and say so.

The segment keys below are published test keys. They protect nothing.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
PLAIN = HERE / "payload-digest-vectors.json"
OUT = HERE / "payload-keyed-digest-vectors.json"

LABEL = b"PALA-1/inference/payload-key"
RT_EVENT = 0x0012

SEGMENT_KEYS = {
    "K1": (1, bytes(range(0x00, 0x20))),
    "K2": (2, bytes(range(0xA0, 0xC0))),
}

# (id, seq, boot_id, note)
CONTEXTS = [
    ("first", 5, bytes(range(0x10, 0x20)), "a tool call at seq 5"),
    ("next-record", 6, bytes(range(0x10, 0x20)), "the record after it, same boot"),
    ("same-seq-new-boot", 5, bytes(range(0x30, 0x40)),
     "seq 5 written again in another boot, as after a crash lost records that had "
     "not reached the disk"),
    ("large-seq", 2**40 + 7, bytes(range(0x10, 0x20)),
     "a seq past 32 bits: all eight bytes, little-endian"),
]

# (id, canonical JSON text, note) - values someone could guess.
GUESSABLE = [
    ("guessable-email", '{"to":"anna.kovalenko@example.org"}', "an e-mail address"),
    ("guessable-phone", '{"phone":"+380441234567"}', "a phone number"),
    ("guessable-customer", '{"customer_id":104233}', "a customer number"),
    ("guessable-path", '{"path":"/home/anna/Documents/tax-2026.pdf"}', "a file path"),
]


def info_for(seq: int, boot_id: bytes) -> bytes:
    return LABEL + struct.pack("<Q", seq) + boot_id + struct.pack("<H", RT_EVENT)


def record_key(segment_key: bytes, info: bytes) -> bytes:
    return hmac.new(segment_key, info + b"\x01", hashlib.sha256).digest()


def keyed(k: bytes, plain_digest: bytes) -> bytes:
    return hmac.new(k, plain_digest, hashlib.sha256).digest()


plain = json.loads(PLAIN.read_text(encoding="utf-8"))
digested = [(c["id"], c["sha256"]) for c in plain["cases"] + plain["deep_cases"] if "sha256" in c]
refused = [(c["id"], c["reason"]) for c in plain["cases"] + plain["deep_cases"]
           if "sha256" not in c]

values = [{"id": vid, "canonical_json_text": text, "note": note,
           "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
          for vid, text, note in GUESSABLE]

contexts = []
keys_at: dict[tuple[str, str], bytes] = {}
for cid, seq, boot_id, note in CONTEXTS:
    info = info_for(seq, boot_id)
    record_keys = {}
    for name, (_key_id, segment_key) in SEGMENT_KEYS.items():
        keys_at[name, cid] = record_key(segment_key, info)
        record_keys[name] = keys_at[name, cid].hex()
    contexts.append({"id": cid, "seq": seq, "boot_id_hex": boot_id.hex(),
                     "record_type": f"0x{RT_EVENT:04x}", "note": note,
                     "info_hex": info.hex(), "record_key_hex": record_keys})


def case(value_id: str, source: str, sha: str, key: str, context: str) -> dict:
    return {"value": value_id, "value_from": source, "sha256": sha,
            "segment_key": key, "key_id": SEGMENT_KEYS[key][0], "context": context,
            "keyed_digest": keyed(keys_at[key, context], bytes.fromhex(sha)).hex()}


# Every digested value of section 11, once, under K1 at the first context.
cases = [case(vid, "payload-digest-vectors.json", sha, "K1", "first") for vid, sha in digested]
# Each guessable value under every context and both keys: eight digests for one value.
for v in values:
    for key in SEGMENT_KEYS:
        for cid, *_ in CONTEXTS:
            cases.append(case(v["id"], "values", v["sha256"], key, cid))

email = values[0]["sha256"]
at_first = keyed(keys_at["K1", "first"], bytes.fromhex(email)).hex()
disclosures = [
    {"id": "the-record-key-and-the-value", "record_digest": at_first, "sha256": email,
     "record_key_hex": keys_at["K1", "first"].hex(), "expect": "match"},
    {"id": "the-record-key-and-another-value", "record_digest": at_first,
     "sha256": values[1]["sha256"],
     "record_key_hex": keys_at["K1", "first"].hex(), "expect": "mismatch"},
    {"id": "the-key-of-the-next-record", "record_digest": at_first, "sha256": email,
     "record_key_hex": keys_at["K1", "next-record"].hex(), "expect": "mismatch",
     "note": "the same value one record later has another key"},
    {"id": "the-key-of-the-same-seq-in-another-boot", "record_digest": at_first, "sha256": email,
     "record_key_hex": keys_at["K1", "same-seq-new-boot"].hex(), "expect": "mismatch"},
    {"id": "the-key-under-another-segment-key", "record_digest": at_first, "sha256": email,
     "record_key_hex": keys_at["K2", "first"].hex(), "expect": "mismatch"},
    {"id": "the-segment-key-itself", "record_digest": at_first, "sha256": email,
     "record_key_hex": SEGMENT_KEYS["K1"][1].hex(), "expect": "mismatch",
     "note": "the segment key is not a record key"},
    {"id": "a-key-of-31-bytes", "record_digest": at_first, "sha256": email,
     "record_key_hex": keys_at["K1", "first"][:31].hex(), "expect": "refused",
     "note": "a record key is 32 bytes; anything else is refused, not tried"},
    {"id": "a-key-of-64-bytes", "record_digest": at_first, "sha256": email,
     "record_key_hex": (keys_at["K1", "first"] + bytes(32)).hex(), "expect": "refused",
     "note": "HMAC pads a short key with zeros, so this key would compute the same digest "
             "as the 32-byte one: the length is checked before anything is computed"},
]

doc = {
    "format": "pala-1 inference profile keyed payload digest vectors",
    "profile_section": "docs/specs/pala-1/profiles/inference.md, section 12",
    "profile_revision": "r10",
    "purpose": (
        "EVT_PAYLOAD_KEYED is HMAC-SHA-256, under a key derived for the one record, over "
        "the section 11 digest of the value. These cases let another implementation check "
        "that it derives the same record key and the same keyed digest, and that it checks "
        "a disclosure the same way."),
    "how_to_read": [
        "The segment keys are published test keys. They protect nothing and are never to "
        "be used.",
        "A context is the header of the record that carries the digest. info_hex is the "
        "label, seq as u64 little-endian, boot_id, record_type as u16 little-endian. "
        "record_key_hex is HMAC-SHA-256(segment key, info || 0x01), for each segment key.",
        "A case names a value by id. value_from says where the value is: "
        "payload-digest-vectors.json (its cases and deep_cases) or the values of this "
        "file. sha256 is its section 11 digest, repeated here so the case can be checked "
        "alone. keyed_digest is HMAC-SHA-256(record key, the 32 bytes of sha256).",
        "values gives canonical_json_text: the text is already the canonical form, so its "
        "UTF-8 bytes are what sha256 is taken over.",
        "no_digest lists the values of payload-digest-vectors.json that have no canonical "
        "form. They have no keyed digest either: the event carries neither tag.",
        "A disclosure is checked by computing HMAC-SHA-256(record_key, sha256) and "
        "comparing it with record_digest. expect is match, mismatch, or refused where the "
        "record key is not 32 bytes.",
    ],
    "label_utf8": LABEL.decode("ascii"),
    "label_hex": LABEL.hex(),
    "segment_keys": [{"id": name, "key_id": key_id, "key_hex": key.hex()}
                     for name, (key_id, key) in SEGMENT_KEYS.items()],
    "counts": {"contexts": len(contexts), "values": len(values), "cases": len(cases),
               "no_digest": len(refused), "disclosures": len(disclosures)},
    "contexts": contexts,
    "values": values,
    "cases": cases,
    "no_digest": [{"value": vid, "reason": reason} for vid, reason in refused],
    "disclosures": disclosures,
}

OUT.write_text(json.dumps(doc, indent=2, ensure_ascii=True) + "\n", encoding="utf-8",
               newline="\n")
print(f"wrote {OUT.name}: {len(cases)} cases, {len(refused)} without a digest, "
      f"{len(disclosures)} disclosures")
