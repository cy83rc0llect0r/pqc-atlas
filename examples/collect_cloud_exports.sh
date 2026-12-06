#!/usr/bin/env bash
# Produce offline key-inventory exports for pqc_atlas's cloud collector. Read-only CLI calls only (list/describe).
# Exports describe key SPECIFICATIONS; they cannot say which workloads use a key, so pqc_atlas reports KMS keys as
# partially assessed. Needs an already-authenticated aws CLI with a read-only role (kms:ListKeys, kms:DescribeKey, acm:ListCertificates).
# GCP and Azure: save the output of `gcloud kms keys list --format=json` wrapped as {"cryptoKeys": [...]}, or
# `az keyvault key list` / `az keyvault key show` as {"value": [{"key": {...}}]}. tests/envgen.py:make_cloud has working shapes.
# Usage: collect_cloud_exports.sh <outdir>
set -uo pipefail
OUT="${1:?outdir}"
mkdir -p "${OUT:?}"
command -v aws >/dev/null || { echo "aws CLI not found" >&2; exit 2; }
for k in $(aws kms list-keys --query 'Keys[].KeyId' --output text); do
  aws kms describe-key --key-id "$k" --query KeyMetadata --output json
done | python3 -c '
import sys, json
dec, s, i, out = json.JSONDecoder(), sys.stdin.read(), 0, []
while True:
    while i < len(s) and s[i].isspace():
        i += 1
    if i >= len(s):
        break
    o, i = dec.raw_decode(s, i)
    out.append(o)
json.dump(out, sys.stdout)' > "${OUT:?}/aws-kms.json"
aws acm list-certificates --output json > "${OUT:?}/aws-acm.json"
echo "done: ${OUT}"
