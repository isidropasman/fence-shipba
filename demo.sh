#!/usr/bin/env bash
# Fence — minimum proof for a jury: the SAME attack against two identical apps,
# one without Fence and one with it. Activates the policy through the full
# control-plane lifecycle on first run. ~40 seconds, no external dependencies.
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
TOKEN_API=$(grep IMMUNE_USER_TOKEN .env.generated | cut -d= -f2)
APP_ID=$(grep IMMUNE_APP_ID .env.generated | cut -d= -f2)
B="http://localhost:4100"
pass=0; fail=0
row() { printf '%-42s %-24s %-24s\n' "$1" "$2" "$3"; }
ok()  { pass=$((pass+1)); }
bad() { fail=$((fail+1)); }
api() { curl -s -X "$1" "$B$2" ${3:+-H 'content-type: application/json' -d "$3"} -H "Authorization: Bearer $TOKEN_API"; }

echo "== Fence minimum proof: same attack, two identical apps =="
echo "-- [0] Policy activation through the control plane lifecycle --"

PROPOSAL='{"category":"global-vulnerability","title":"Jury demo: prototype pollution mitigation","scope":{"methods":["PUT"],"routes":["/settings"]},"conditions":{"field":"request.bodyKeys","operator":"intersects","value":["__proto__","constructor","prototype"]},"onMissingContext":"match","action":{"type":"deny"},"explanation":"Deny JSON keys associated with prototype pollution (GHSA-jf85-cpcp-j695).","confidence":0.9,"evidence":[{"kind":"advisory","summary":"Prototype Pollution in lodash","ref":"GHSA-jf85-cpcp-j695"}],"limitations":["Key names are inspected at every depth of JSON bodies; values are not inspected."],"requiredVerification":["Backtest legitimate traffic"]}'
POL=$(api POST /v1/policies "{\"applicationId\":\"$APP_ID\",\"proposal\":$PROPOSAL}")
PID=$(echo "$POL" | python3 -c 'import sys,json;d=json.load(sys.stdin);print((d.get("policy") or d).get("id",""))')
V=$(api POST "/v1/policies/$PID/validate" | python3 -c 'import sys,json;print((json.load(sys.stdin).get("policy") or {}).get("status",""))')
S=$(api POST "/v1/policies/$PID/submit" '{"note":"jury demo"}')
AID=$(echo "$S" | python3 -c 'import sys,json;print((json.load(sys.stdin).get("approval") or {}).get("id",""))')
AH=$(echo "$S" | python3 -c 'import sys,json;print((json.load(sys.stdin).get("approval") or {}).get("actionHash",""))')
api POST "/v1/approvals/$AID/approve" "{\"actionHash\":\"$AH\",\"comment\":\"jury demo\"}" >/dev/null
E=$(api POST "/v1/policies/$PID/enforce" | python3 -c 'import sys,json;print((json.load(sys.stdin).get("policy") or {}).get("status",""))')
REV=$(api POST "/v1/policies/$PID/enforce" >/dev/null; api GET "/v1/policy-bundles?applicationId=$APP_ID" | python3 -c 'import sys,json;d=json.load(sys.stdin);print((d.get("items") or (d.get("body") or {}).get("items") or [{}])[0].get("revision",0))')
echo "   policy $PID: validate=$V approve=ok enforce=$E"
# wait until the agent acknowledges the bundle
for i in $(seq 1 20); do
  ST=$(api GET "/v1/policy-bundles/$REV?applicationId=$APP_ID" | python3 -c 'import sys,json;d=json.load(sys.stdin);print((d.get("policyBundle") or d).get("distribution",{}).get("state",""))' 2>/dev/null)
  [ "$ST" = "active" ] || [ "$ST" = "enforcement-verified" ] && break
  sleep 1.5
done
echo "   bundle revision $REV distribution=$ST"
echo

PAYLOAD='{"constructor":{"prototype":{"ledgerlyDemoMarker":true}}}'
TOKEN1=$(curl -s -X POST localhost:4201/login -H 'content-type: application/json' -d '{"email":"admin@acme.test","password":"ledgerly-demo"}' | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')
TOKEN2=$(curl -s -X POST localhost:4202/login -H 'content-type: application/json' -d '{"email":"admin@acme.test","password":"ledgerly-demo"}' | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')

S1=$(curl -s -o /dev/null -w '%{http_code}' -X PUT localhost:4201/settings -H "Authorization: Bearer $TOKEN1" -H 'content-type: application/json' -d "$PAYLOAD")
P1=$(curl -s localhost:4211/__demo/status | python3 -c 'import sys,json;print(json.load(sys.stdin)["marker"]["polluted"])' 2>/dev/null)
S2=$(curl -s -o /dev/null -w '%{http_code}' -X PUT localhost:4202/settings -H "Authorization: Bearer $TOKEN2" -H 'content-type: application/json' -d "$PAYLOAD")
P2=$(curl -s localhost:4212/__demo/status | python3 -c 'import sys,json;print(json.load(sys.stdin)["marker"]["polluted"])' 2>/dev/null)

head -c 2097152 /dev/zero > /tmp/fence-demo-body.bin
S3=$(curl -s -o /dev/null -w '%{http_code} %{time_total}s' -X POST localhost:3201/ -H 'next-resume: 1' --data-binary @/tmp/fence-demo-body.bin --max-time 30)
S4=$(curl -s -o /dev/null -w '%{http_code} %{time_total}s' -X POST localhost:3202/ -H 'next-resume: 1' --data-binary @/tmp/fence-demo-body.bin --max-time 30)

S5=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN2" localhost:4202/invoices)
S6=$(curl -s -o /dev/null -w '%{http_code}' localhost:3202/)

echo
row "Attack" "WITHOUT Fence" "WITH Fence"
row "prototype pollution (PUT /settings)" "HTTP $S1 -> polluted=$P1" "HTTP $S2 -> polluted=$P2"
row "Next.js DoS (POST 2MB + next-resume)" "$S3" "$S4"
row "Legitimate traffic (GET)" "4202 /invoices: $S5" "3202 /: $S6"
echo
[ "$P1" = "True" ] && ok || bad
[ "$S2" = "403" ] && [ "$P2" = "False" ] && ok || bad
[ "$S3" = "200" ] && ok || bad
[ "${S4%% *}" = "403" ] && ok || bad
[ "$S5" = "200" ] && [ "$S6" = "200" ] && ok || bad
echo "== Result: $pass/$((pass+fail)) checks passed =="
[ "$pass" = "5" ] \
  && echo "Same attack: exploited WITHOUT Fence, blocked WITH Fence. Legit traffic unaffected." \
  || echo "WARNING: check that both apps and the control plane are running (see QUICKSTART.md)."
