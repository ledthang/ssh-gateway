#!/usr/bin/env bash
set -euo pipefail

# Hosted synthetic smoke: /dev/null must never become a live serial console.
# The dedicated socket and both non-root containers are real. No USB is used.
root=$(mktemp -d)
export COMPOSE_PROJECT_NAME="sgserialci$$"
export BUILD_REVISION="${GITHUB_SHA:-$(git rev-parse HEAD)}"
export SERIAL_DEVICE=/dev/null SERIAL_DEVICE_GID=65534
export SERIAL_SOCKET_DIR="$root/socket"
export SERIAL_PORT_JSON='{"id":"example-console","label":"Example console","enrollment":"d2753586-a40a-4995-9cb9-b11297759c64"}'
compose=(docker compose -f compose.example.yml -f compose.serial.yml)
cleanup() {
  "${compose[@]}" --profile serial down -v --remove-orphans >/dev/null 2>&1 || true
  sudo rm -rf -- "$root"
}
trap cleanup EXIT
sudo install -d -o 10002 -g 10001 -m 0750 "$SERIAL_SOCKET_DIR"
"${compose[@]}" config -q
"${compose[@]}" --profile serial config --format json > "$root/compose.json"
python3 - "$root/compose.json" <<'PY'
import json, sys

with open(sys.argv[1]) as stream:
    services = json.load(stream)["services"]
g, w = services["ssh-gateway"], services["serial-worker"]
assert not g.get("devices") and not g.get("depends_on")
assert g["build"]["args"]["BUILD_REVISION"] == w["build"]["args"]["BUILD_REVISION"] != ""
assert g["read_only"] and g["environment"]["WEB_SECURE_COOKIE"] == "true"
assert g["environment"]["SERIAL_BROWSER_ENABLED"] == "true"
assert g["environment"]["SERIAL_PORT_JSON"] == w["environment"]["SERIAL_PORT_JSON"]
assert all(p["host_ip"] == "127.0.0.1" for p in g["ports"])
assert w["profiles"] == ["serial"] and w["restart"] == "no" and w["network_mode"] == "none"
assert w["user"] == "10002:10001" and w["cap_drop"] == ["ALL"]
assert w["group_add"] == ["65534"] and w["security_opt"] == ["no-new-privileges:true"]
assert w["read_only"] and not w.get("privileged") and not w.get("ports") and not w.get("cap_add")
devices = w["devices"]
assert devices in (
    ["/dev/null:/dev/gateway-console:rw"],
    [{"source": "/dev/null", "target": "/dev/gateway-console", "permissions": "rw"}],
)
target = "/run/ssh-gateway-serial"
assert len(w["volumes"]) == 1 and w["volumes"][0]["target"] == target
m = next(v for v in g["volumes"] if v["target"] == target)
assert m["source"] == w["volumes"][0]["source"] and m["read_only"]
assert not m.get("bind", {}).get("create_host_path")
assert not w["volumes"][0].get("bind", {}).get("create_host_path")
PY
docker tag ssh-gateway:ci "${COMPOSE_PROJECT_NAME}-ssh-gateway:latest"
"${compose[@]}" --profile serial build serial-worker
for image in "${COMPOSE_PROJECT_NAME}-ssh-gateway:latest" "${COMPOSE_PROJECT_NAME}-serial-worker:latest"; do
  test "$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")" = "$BUILD_REVISION"
done
"${compose[@]}" up -d --no-build ssh-gateway
test -z "$("${compose[@]}" --profile serial ps -aq serial-worker)"

gateway_check() {
  "${compose[@]}" exec -T ssh-gateway node -e '
    fetch("http://127.0.0.1:3000/healthz")
      .then(r=>{if(!r.ok)throw Error("gateway failed");})
      .catch(()=>process.exit(1));'
}
ready=0
for _ in $(seq 1 30); do
  if gateway_check; then ready=1; break; fi
  sleep 1
done
test "$ready" = 1
"${compose[@]}" up -d --no-build serial-worker
"${compose[@]}" exec -T serial-worker python3 -I -c '
import fcntl, importlib.util, os, select, socket, termios
for name in ("pip", "ensurepip", "setuptools", "msgpack", "urllib3"):
    assert importlib.util.find_spec(name) is None, name
assert (os.getuid(), os.getgid()) == (10002, 10001)
assert 65534 in os.getgroups()
with open("/proc/self/status") as f:
    fields = dict((line.split(":", 1)[0], line.split(":", 1)[1].strip()) for line in f if ":" in line)
assert int(fields["CapEff"], 16) == 0 and fields["NoNewPrivs"] == "1"
'
worker=$("${compose[@]}" ps -q serial-worker)
test "$(docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.RestartPolicy.Name}}' "$worker")" = "none true no"

ready=0
for _ in $(seq 1 20); do
  if "${compose[@]}" exec -T ssh-gateway node -e '
    const fs=require("node:fs"), net=require("node:net");
    if(fs.existsSync("/dev/gateway-console"))process.exit(1);
    const socket=net.createConnection("/run/ssh-gateway-serial/console.sock");
    let output="";
    socket.setTimeout(1500,()=>socket.destroy(Error("fixture timeout")));
    const {id,enrollment}=JSON.parse(process.env.SERIAL_PORT_JSON);
    socket.once("connect",()=>socket.write("OPEN "+id+" "+enrollment+"\n"));
    socket.on("data",chunk=>output+=chunk);
    socket.on("error",()=>{process.exitCode=1;});
    socket.on("end",()=>{if(output!=="OFFLINE\n")process.exitCode=1;});'; then
    ready=1; break
  fi
  sleep 1
done
test "$ready" = 1
"${compose[@]}" stop serial-worker
gateway_check
# Keep the tested image available to Trivy after Compose teardown.
docker tag "${COMPOSE_PROJECT_NAME}-serial-worker:latest" ssh-gateway-serial:scan
