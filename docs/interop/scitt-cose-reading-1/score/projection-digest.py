# per_case_sha256 as interop-kit-cose r13 computes it in verify_frozen.py: SHA-256 over the
# sorted lines "id<TAB>status<TAB>conformance<TAB>reasonParity" of a harness report.
import hashlib, json, sys
r = json.load(open(sys.argv[1]))
lines = sorted(f"{v['id']}\t{v.get('status')}\t{v.get('conformance','')}\t{v.get('reasonParity','')}" for v in r["vectors"])
print(hashlib.sha256("\n".join(lines).encode()).hexdigest())
