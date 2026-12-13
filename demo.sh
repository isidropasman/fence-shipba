#!/usr/bin/env bash
# Fence — product verification: the SAME attack against two identical apps,
# one without Fence and one with it. Activates the policy through the full
# control-plane lifecycle (reuses an already-enforced one on re-runs), waits
# for the agent to apply the signed bundle, and checks legitimate traffic is
# unaffected. No external dependencies.
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"
TOKEN_API=$(grep FENCE_USER_TOKEN .env.generated | cut -d= -f2)
APP_ID=$(grep FENCE_APP_ID .env.generated | cut -d= -f2)
B="http://localhost:4100"
pass=0; fail=0
row() { printf '%-42s %-24s %-24s\n' "$1" "$2" "$3"; }
ok()  { pass=$((pass+1)); }
bad() { fail=$((fail+1)); }
api() { curl -s -X "$1" "$B$2" ${3:+-H 'content-type: application/json' -d "$3"} -H "Authorization: Bearer $TOKEN_API"; }

echo "== Fence product verification: same attack, two identical apps =="
echo "-- [0] Clean state --"
curl -s -X POST localhost:4211/__demo/reset >/dev/null; curl -s -X POST localhost:4212/__demo/reset >/dev/null
echo "   demo instances reset"

echo "-- [1] Policy through the control-plane lifecycle --"
EXISTING=$(api GET "/v1/policies?q=prototype%20pollution%20mitigation&limit=50" | python3 -c '
import sys,json
d=json.load(sys.stdin)
items=d.get("items") or (d.get("body") or {}).get("items") or []
en=[p for p in items if p.get("status")=="ENFORCING"]
print(en[0]["id"] if en else "")' 2>/dev/null)
if [ -n "$EXISTING" ]; then
  PID="$EXISTING"; echo "   reusing enforced policy $PID"
else
  PROPOSAL='{"category":"global-vulnerability","title":"Verification: prototype pollution mitigation","scope":{"methods":["PUT"],"routes":["/settings"]},"conditions":{"field":"request.bodyKeys","operator":"intersects","value":["__proto__","constructor","prototype"]},"onMissingContext":"match","action":{"type":"deny"},"explanation":"Deny JSON keys associated with prototype pollution (GHSA-jf85-cpcp-j695).","confidence":0.9,"evidence":[{"kind":"advisory","summary":"Prototype Pollution in lodash","ref":"GHSA-jf85-cpcp-j695"}],"limitations":["Key names are inspected at every depth of JSON bodies; values are not inspected."],"requiredVerification":["Backtest legitimate traffic"]}'
  PID=$(api POST /v1/policies "{\"applicationId\":\"$APP_ID\",\"proposal\":$PROPOSAL}" | python3 -c 'import sys,json;d=json.load(sys.stdin);print((d.get("policy") or d).get("id",""))')
  V=$(api POST "/v1/policies/$PID/validate" | python3 -c 'import sys,json;print((json.load(sys.stdin).get("policy") or {}).get("status",""))')
  S=$(api POST "/v1/policies/$PID/submit" '{"note":"verification"}')
  AID=$(echo "$S" | python3 -c 'import sys,json;print((json.load(sys.stdin).get("approval") or {}).get("id",""))')
  AH=$(echo "$S" | python3 -c 'import sys,json;print((json.load(sys.stdin).get("approval") or {}).get("actionHash",""))')
  api POST "/v1/approvals/$AID/approve" "{\"actionHash\":\"$AH\",\"comment\":\"verification\"}" >/dev/null
  E=$(api POST "/v1/policies/$PID/enforce" | python3 -c 'import sys,json;print((json.load(sys.stdin).get("policy") or {}).get("status",""))')
  echo "   policy $PID: validate=$V approve=ok enforce=$E"
fi

# Attacking before the agent holds the rule would pollute the protected instance too: wait for the policy to be active there.
for _ in $(seq 1 30); do
  POLICIES=$(curl -s localhost:4212/__demo/status | python3 -c 'import sys,json;print(json.load(sys.stdin)["fence"]["agent"]["policyCount"])' 2>/dev/null)
  [ "${POLICIES:-0}" -gt 0 ] && break; sleep 2
done
PAYLOAD='{"constructor":{"prototype":{"ledgerlyDemoMarker":true}}}'
TOKEN1=$(curl -s -X POST localhost:4201/login -H 'content-type: application/json' -d '{"email":"admin@acme.test","password":"ledgerly-demo"}' | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')
TOKEN2=$(curl -s -X POST localhost:4202/login -H 'content-type: application/json' -d '{"email":"admin@acme.test","password":"ledgerly-demo"}' | python3 -c 'import sys,json;print(json.load(sys.stdin).get("token",""))')

# Attack the UNPROTECTED instance: the exploit lands.
S1=$(curl -s -o /dev/null -w '%{http_code}' -X PUT localhost:4201/settings -H "Authorization: Bearer $TOKEN1" -H 'content-type: application/json' -d "$PAYLOAD")
P1=$(curl -s localhost:4211/__demo/status | python3 -c 'import sys,json;print(json.load(sys.stdin)["marker"]["polluted"])' 2>/dev/null)

echo "-- [2] Same attack against the protected instance (waiting for the signed bundle) --"
S2="200"; tried=0
while [ "$S2" != "403" ] && [ "$tried" -lt 30 ]; do
  S2=$(curl -s -o /dev/null -w '%{http_code}' -X PUT localhost:4202/settings -H "Authorization: Bearer $TOKEN2" -H 'content-type: application/json' -d "$PAYLOAD")
  tried=$((tried+1)); [ "$S2" != "403" ] && sleep 5
done
[ "$S2" != "403" ] && echo "   WARNING: agent has not applied the bundle after 150s" || true
echo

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
[ "$S1" = "200" ] && [ "$P1" = "True" ] && ok || bad
[ "$S2" = "403" ] && [ "$P2" = "False" ] && ok || bad
[ "${S3%% *}" = "200" ] && ok || bad
[ "${S4%% *}" = "403" ] && ok || bad
[ "$S5" = "200" ] && [ "$S6" = "200" ] && ok || bad
echo "== Result: $pass/$((pass+fail)) checks passed =="
[ "$pass" = "5" ] \
  && echo "Same attack: exploited WITHOUT Fence, blocked WITH Fence. Legit traffic unaffected." \
  || echo "WARNING: check that both apps and the control plane are running (see QUICKSTART.md)."
curl -s -X POST localhost:4211/__demo/reset >/dev/null; curl -s -X POST localhost:4212/__demo/reset >/dev/null
