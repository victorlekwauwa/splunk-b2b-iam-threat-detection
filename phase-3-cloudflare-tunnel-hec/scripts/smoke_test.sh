#!/usr/bin/env bash
set -euo pipefail

: "${HEC_ENDPOINT:?Set HEC_ENDPOINT}"
: "${HEC_TOKEN:?Set HEC_TOKEN}"

curl -sS -X POST "$HEC_ENDPOINT" \
  -H "Authorization: Splunk $HEC_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "host": "'"${TARGET_HOST:-b2b-api-service}"'",
    "source": "'"${TARGET_SOURCE:-b2b-iam-audit}"'",
    "sourcetype": "_json",
    "event": {
      "action": "stage_index_check",
      "actor_id": "test_user",
      "outcome": "success"
    }
  }'
echo ""
