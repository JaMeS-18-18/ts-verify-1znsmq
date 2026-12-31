#!/bin/bash
# publish out/* to results/<TAG>_<name> via GitHub Contents API (uses GITHUB_TOKEN)
set -u
TAG="${1:-misc}"
API="https://api.github.com/repos/${GITHUB_REPOSITORY}/contents"
shopt -s nullglob
for f in out/*; do
  [ -f "$f" ] || continue
  name=$(basename "$f")
  path="results/${TAG}_${name}"
  sha=$(curl -sS -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" "${API}/${path}?ref=main" | python3 -c 'import sys,json
try:
    j=json.load(sys.stdin); print(j.get("sha","") if isinstance(j,dict) else "")
except Exception: print("")')
  body=$(python3 - "$name" "$f" "$sha" <<'PY'
import sys, json, base64
name, fn, sha = sys.argv[1], sys.argv[2], sys.argv[3]
b = base64.b64encode(open(fn,'rb').read()).decode()
d = {"message": "result " + name, "content": b, "branch": "main"}
if sha: d["sha"] = sha
print(json.dumps(d))
PY
)
  code=$(curl -sS -X PUT -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" -H "Content-Type: application/json" -d "$body" "${API}/${path}" -o /dev/null -w '%{http_code}')
  echo "publish $path $code"
done
