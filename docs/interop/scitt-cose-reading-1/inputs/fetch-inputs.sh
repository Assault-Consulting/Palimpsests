#!/usr/bin/env bash
# Rebuild the inputs of scitt-cose-reading-1 from their public sources and check them
# against SHA256SUMS. Usage: fetch-inputs.sh <empty output directory>
set -euo pipefail
OUT=${1:?usage: fetch-inputs.sh <empty output directory>}
HERE=$(cd "$(dirname "$0")" && pwd)
WHEEL_SHA=a385488f68b5a856e04b1bc7412d12e1ae4c63ec1bcd20c823ff459cfc1fe9d0
TAG=v0.39.0
mkdir -p "$OUT" && cd "$OUT"
TMP=$(mktemp -d)

# 27 statement files: agent-evidence-vectors 0.39.0 from PyPI
python3 -m pip download --no-deps --only-binary :all: agent-evidence-vectors==0.39.0 -d "$TMP" -q
echo "$WHEEL_SHA  $TMP/agent_evidence_vectors-0.39.0-py3-none-any.whl" | sha256sum -c -
python3 -m zipfile -e "$TMP/agent_evidence_vectors-0.39.0-py3-none-any.whl" "$TMP/w"
C="$TMP/w/agent_evidence_vectors/corpora/vectors-scitt-cose"
mkdir -p statements profile
cp "$C"/statements/*.json statements/

# The profile, at the tag the wheel was built from
curl -sSfL -o profile/scitt-cose.md \
  "https://raw.githubusercontent.com/probityai/agent-evidence-vectors/$TAG/profiles/scitt-cose.md"

# The "What a vector file is" section of the corpus README, verbatim, with a two-line header
python3 - "$C/README.md" <<'PY'
import sys
src = open(sys.argv[1]).read()
i = src.index('## What a vector file is'); j = src.index('## Running it')
open('profile/vector-file-format.md', 'w').write(
    "Verbatim excerpt (section \"What a vector file is\") of vectors-scitt-cose/README.md,\n"
    "agent-evidence-vectors 0.39.0 (PyPI wheel sha256 a385488f68b5a856e04b1bc7412d12e1ae4c63ec1bcd20c823ff459cfc1fe9d0).\n\n"
    + src[i:j].rstrip() + "\n")
PY

# The contract and the code vocabulary were written for this reading and ship beside this script
cp "$HERE/contract.md" "$HERE/codes.json" .
sha256sum -c "$HERE/SHA256SUMS"
rm -rf "$TMP"
