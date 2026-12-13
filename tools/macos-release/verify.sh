#!/bin/zsh
# Real-traffic acceptance of the running app; never trusts UI indicators. Exits non-zero on failure.
D="$HOME/Library/Application Support/local.ai-residential.clash-verge"
SOCK=/var/run/clash-verge-service-guard/users/501/verge-mihomo.sock
EXPECTED=${EXPECTED_IP:-130.254.37.102}
SEC=$(grep -E "^secret:" "$D/clash-verge.yaml" | sed "s/secret: *//; s/['\"]//g")
group() {
  TS_CLASH_VERIFY_SECRET="$SEC" TS_CLASH_VERIFY_SOCKET="$SOCK" TS_CLASH_VERIFY_GROUP="$1" python3 - <<'PY'
import http.client
import json
import os
import socket

controller = http.client.HTTPConnection("localhost", timeout=4)
try:
    controller.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    controller.sock.settimeout(4)
    controller.sock.connect(os.environ["TS_CLASH_VERIFY_SOCKET"])
    controller.request("GET", "/proxies/" + os.environ["TS_CLASH_VERIFY_GROUP"], headers={
        "Authorization": "Bearer " + os.environ["TS_CLASH_VERIFY_SECRET"],
    })
    response = controller.getresponse()
    data = response.read(65537)
    if response.status == 200 and len(data) <= 65536:
        print(json.loads(data).get("now", ""))
except Exception:
    pass
finally:
    controller.close()
PY
}
codex_route() {
  TS_CLASH_VERIFY_SECRET="$SEC" TS_CLASH_VERIFY_SOCKET="$SOCK" TS_CLASH_VERIFY_PORT="$P" python3 - <<'PY'
import http.client
import ipaddress
import json
import os
import socket
import ssl
import time

class Controller(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(os.environ["TS_CLASH_VERIFY_SOCKET"])

def ordinary_chain(source_port):
    controller = Controller("localhost", timeout=2)
    try:
        controller.request("GET", "/connections", headers={
            "Authorization": "Bearer " + os.environ["TS_CLASH_VERIFY_SECRET"],
        })
        response = controller.getresponse()
        data = response.read(4 * 1024 * 1024 + 1)
        if response.status != 200 or len(data) > 4 * 1024 * 1024:
            raise ValueError("Controller response unconfirmed")
        for connection in json.loads(data).get("connections", []):
            metadata = connection.get("metadata", {})
            if (metadata.get("sourceIP") != "127.0.0.1"
                    or str(metadata.get("sourcePort")) != str(source_port)
                    or metadata.get("host", "").rstrip(".").lower() != "chatgpt.com"
                    or str(metadata.get("destinationPort")) != "443"):
                continue
            chain = connection.get("chains", [])
            return (isinstance(chain, list) and "TS Clash Relay" in chain
                    and all(isinstance(node, str)
                            and not node.startswith("AI Residential ")
                            and node not in {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}
                            for node in chain))
        return False
    finally:
        controller.close()

def verify():
    with socket.create_connection(("127.0.0.1", int(os.environ["TS_CLASH_VERIFY_PORT"])), timeout=20) as stream:
        source_port = stream.getsockname()[1]
        stream.sendall(b"CONNECT chatgpt.com:443 HTTP/1.1\r\nHost: chatgpt.com:443\r\n\r\n")
        header = bytearray()
        while not header.endswith(b"\r\n\r\n"):
            byte = stream.recv(1)
            if not byte or len(header) >= 16384:
                raise ValueError("Proxy tunnel unconfirmed")
            header.extend(byte)
        if header.split(b"\r\n", 1)[0].split()[1:2] != [b"200"]:
            raise ValueError("Proxy tunnel refused")
        with ssl.create_default_context().wrap_socket(stream, server_hostname="chatgpt.com") as tls:
            # Withhold the final header terminator until the same live socket's route is observed.
            tls.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: keep-alive\r\n")
            deadline = time.monotonic() + 4
            while not ordinary_chain(source_port):
                if time.monotonic() >= deadline:
                    raise ValueError("Ordinary connection chain unconfirmed")
                time.sleep(0.1)
            tls.sendall(b"\r\n")
            response = http.client.HTTPResponse(tls)
            response.begin()
            body = response.read(65537)
            if response.status != 200 or len(body) > 65536:
                raise ValueError("ChatGPT trace response unconfirmed")
            addresses = [line[3:] for line in body.decode("ascii").splitlines() if line.startswith("ip=")]
            if len(addresses) != 1:
                raise ValueError("ChatGPT trace IP missing")
            ipaddress.ip_address(addresses[0])

try:
    verify()
    print("ordinary_relay")
except Exception:
    print("unconfirmed")
PY
}
port() { scutil --proxy | awk '/HTTPPort/{print $3}'; }

for i in $(seq 1 24); do
  [ "$(group AI%20Residential%20Claude)" = "AI Residential Egress" ] && [ -n "$(port)" ] && break
  sleep 10
done
fail=0
check() { if [ "$2" = "$3" ]; then echo "  ok   $1: $2"; else echo "  FAIL $1: got '$2', want '$3'"; fail=1; fi; }
P=$(port)
check "system proxy enabled" "${P:+yes}" yes
check "Claude group" "$(group AI%20Residential%20Claude)" "AI Residential Egress"
check "Codex live chain, HTTP 200 and trace" "$(codex_route)" "ordinary_relay"
for u in https://claude.ai/cdn-cgi/trace; do
  check "$u exit" "$(curl -s -x http://127.0.0.1:$P -m 20 $u | sed -n 's/^ip=//p')" "$EXPECTED"
done
check "ipify exit" "$(curl -s -x http://127.0.0.1:$P -m 20 https://api.ipify.org)" "$EXPECTED"
check "domestic via proxy" "$(curl -s -x http://127.0.0.1:$P -m 10 -o /dev/null -w '%{http_code}' https://www.baidu.com)" 200
exit $fail
