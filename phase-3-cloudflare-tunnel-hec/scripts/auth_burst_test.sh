#!/usr/bin/env bash
set -euo pipefail

: "${HEC_ENDPOINT:?Set HEC_ENDPOINT}"
: "${HEC_TOKEN:?Set HEC_TOKEN}"

while IFS='|' read -r ip country city action outcome actor; do
  curl -s -o /dev/null -w "%{http_code} -> ${ip} (${city}, ${country}) [${action}:${outcome}]\n" \
    -X POST "$HEC_ENDPOINT" \
    -H "Authorization: Splunk $HEC_TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"time\":$(date +%s),\"host\":\"${TARGET_HOST:-b2b-api-service}\",\"source\":\"${TARGET_SOURCE:-b2b-iam-audit}\",\"sourcetype\":\"_json\",\"event\":{\"action\":\"${action}\",\"actor_id\":\"${actor}\",\"org_id\":\"org_sample\",\"outcome\":\"${outcome}\",\"src_ip\":\"${ip}\",\"city\":\"${city}\",\"country\":\"${country}\"}}"
  sleep 0.2
done << 'EOF'
198.51.100.14|United States|New York|login_failed|failure|usr_sample
203.0.113.42|United Kingdom|London|login_failed|failure|usr_sample
192.0.2.88|Germany|Berlin|login_failed|failure|usr_sample
198.51.100.201|Japan|Tokyo|login_failed|failure|usr_sample
203.0.113.119|Canada|Toronto|login_failed|failure|usr_sample
192.0.2.154|Brazil|Sao Paulo|login_failed|failure|usr_sample
198.51.100.73|India|Mumbai|login_failed|failure|usr_sample
203.0.113.210|Australia|Sydney|login_failed|failure|usr_sample
192.0.2.29|South Africa|Johannesburg|login_failed|failure|usr_sample
198.51.100.165|France|Paris|login_failed|failure|usr_sample
102.89.44.118|Nigeria|Lagos|login_success|success|usr_sample
EOF
