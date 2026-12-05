#!/usr/bin/env bash
# Score the frozen verifier with the harness of agent-evidence-vectors 0.39.0.
# The scoring run behind SCORE.md was made with the network disabled (unshare -n) once the
# packages were installed. Usage: score/score.sh <scratch dir>
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=${1:?usage: score.sh <scratch dir>}; mkdir -p "$W"
python3 -m venv "$W/venv"
"$W/venv/bin/pip" download -q --no-deps --only-binary :all: agent-evidence-vectors==0.39.0 -d "$W"
echo "a385488f68b5a856e04b1bc7412d12e1ae4c63ec1bcd20c823ff459cfc1fe9d0  $W/agent_evidence_vectors-0.39.0-py3-none-any.whl" | sha256sum -c -
"$W/venv/bin/pip" install -q --no-deps "$W/agent_evidence_vectors-0.39.0-py3-none-any.whl"
"$W/venv/bin/pip" install -q cbor2==6.3.0 cryptography==50.0.1
"$W/venv/bin/agent-evidence-vectors" --corpus vectors-scitt-cose \
  --verifier "$W/venv/bin/python $HERE/verifier/verifier.py" --report "$W/harness-report.json"
