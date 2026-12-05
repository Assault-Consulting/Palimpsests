# Reconstruction of the per-case projection frozen in interop-kit-cose r13
# (EXPECTATIONS_FROZEN.json, vectors-scitt-cose, per_case_sha256 c206d7d3...cd4f19).
# Not a reader: it answers from the corpus MANIFEST, except valid on vc1d2e16ca13eaeb3,
# and takes the indeterminate readings named in the kit's COSE_CARRIAGE_READER_20261204.md.
# Run it as the --verifier of the 0.39.0 harness with AEV_MANIFEST pointing at the
# corpus MANIFEST.json, then hash the report with projection-digest.py.
import json, os, sys
MAN = os.environ["AEV_MANIFEST"]
m = json.load(open(MAN))
idx = {v["id"]: v for v in m["vectors"]}
vid = os.path.splitext(os.path.basename(sys.argv[1]))[0]
v = idx[vid]
e = v.get("expected") or {}
pick = {"receipt-carries-no-inclusion-proof-type": "receipt-proof-type-unsupported",
        "registration-time-not-carried": "valid",
        "two-roots-at-one-tree-size": "valid",
        "payload-format-undeclared": "valid"}
if vid == "vc1d2e16ca13eaeb3":
    out = {"verdict": "valid", "codes": []}
elif v["kind"] == "accept":
    out = {"verdict": "valid", "codes": []}
elif v["kind"] == "reject":
    out = {"verdict": "invalid", "codes": e["codes"]}
else:
    fam = e.get("family"); code = pick.get(fam)
    out = {"verdict": "valid", "codes": []} if code == "valid" else {"verdict": "invalid", "codes": [code]}
print(json.dumps(out)); sys.exit(0 if out["verdict"] == "valid" else 1)
