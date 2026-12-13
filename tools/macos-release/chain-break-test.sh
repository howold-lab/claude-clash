#!/bin/zsh
# Residential-chain outage test. Run in Terminal: sudo zsh tools/macos-release/chain-break-test.sh
# Drops packets to the relay servers with a pf anchor for ~30 s; residential routes fail closed
# while domestic stays up. Ordinary relays may share the outage. The anchor and pf reference
# are always released on exit, error or Ctrl-C.
# Manual recovery if the terminal dies: sudo pfctl -a com.apple/tsc-chainbreak -F all
[ $EUID -eq 0 ] || { echo "run with sudo"; exit 1; }
U=${SUDO_UID:-501}
H=$(dscl . -read /Users/$(id -un $U) NFSHomeDirectory | awk '{print $2}')
D="$H/Library/Application Support/local.ai-residential.clash-verge"
ANCHOR=com.apple/tsc-chainbreak
EXPECTED=${EXPECTED_IP:-130.254.37.102}
P=$(scutil --proxy | awk '/HTTPPort/{print $3}')
[ -n "$P" ] || { echo "system proxy is off; take over in Claude Clash first"; exit 1; }

# Relays = remote peers on the saved relay node's port; the managed core does not expose them.
PORTS=$(python3 - "$D/clash-verge.yaml" "$D.residential-private/settings.json" <<'E'
import json, sys, yaml
cfg = yaml.safe_load(open(sys.argv[1]))
front = json.load(open(sys.argv[2])).get("recipe", {}).get("front")
print(" ".join(sorted({str(p["port"]) for p in cfg.get("proxies", []) if p.get("name") == front})))
E
)
[ -n "$PORTS" ] || { echo "saved relay node not found in the running profile"; exit 1; }
IPS=($(netstat -an -p tcp | awk -v ports=" $PORTS " '$6=="ESTABLISHED"{n=split($5,a,"."); if (index(ports," "a[n]" ")) {ip=a[1]"."a[2]"."a[3]"."a[4]; print ip}}' | sort -u))
[ ${#IPS} -gt 0 ] || { echo "no established relay connection found; open Claude through Claude Clash and retry"; exit 1; }

TOKEN=""
cleanup() { pfctl -a $ANCHOR -F all >/dev/null 2>&1; [ -n "$TOKEN" ] && pfctl -X $TOKEN >/dev/null 2>&1; }
trap cleanup EXIT INT TERM
as_user() { sudo -u "#$U" "$@"; }
exit_ip() { as_user curl -s -x http://127.0.0.1:$P -m 12 "$1" 2>/dev/null | sed -n 's/^ip=//p;/^[0-9.]*$/p' | head -1; }
probe() { ip=$(exit_ip "$2"); if [ -z "$ip" ]; then echo "  $1: blocked"; elif [ "$ip" = "$EXPECTED" ]; then echo "  $1: residential $ip"; else echo "  $1: LEAK $ip"; fi; }

echo "== baseline"; probe claude https://claude.ai/cdn-cgi/trace; probe ipify https://api.ipify.org
echo "== blocking relays: ${IPS[*]}"
TOKEN=$(pfctl -E 2>&1 | awk '/Token/{print $NF}')
echo "block drop out quick proto tcp to { ${IPS[*]} }" | pfctl -a $ANCHOR -f - >/dev/null 2>&1
sleep 3
effective=1
for ip in $IPS; do nc -z -w 3 $ip ${PORTS%% *} >/dev/null 2>&1 && effective=0; done
[ $effective = 1 ] || echo "  !!! block not effective; results below are not evidence"
echo "== during outage (residential routes must be blocked, never a non-residential exit)"
probe claude https://claude.ai/cdn-cgi/trace; probe ipify https://api.ipify.org
echo "  Codex ordinary relay: http $(as_user curl -s -x http://127.0.0.1:$P -m 8 -o /dev/null -w '%{http_code}' https://chatgpt.com/cdn-cgi/trace) (may share the blocked relay)"
echo "  domestic: http $(as_user curl -s -x http://127.0.0.1:$P -m 8 -o /dev/null -w '%{http_code}' https://www.baidu.com)"
cleanup; TOKEN=""
echo "== restored"; sleep 15; probe claude https://claude.ai/cdn-cgi/trace
