#!/usr/bin/env bash
set -euo pipefail

docker build --build-arg BUILD_REVISION="${GITHUB_SHA}" -t ssh-gateway:ci .
docker run -d --rm --name ssh-gateway-ci \
  -p 127.0.0.1:3012:3000 -p 127.0.0.1:3013:3001 ssh-gateway:ci
trap 'docker stop ssh-gateway-ci >/dev/null 2>&1 || true' EXIT
docker exec ssh-gateway-ci sh -ec 'for tool in npm npx yarn yarnpkg corepack; do ! command -v "$tool"; done'
docker exec ssh-gateway-ci ssh-gateway --help | grep -q 'Usage: ssh-gateway'
docker exec ssh-gateway-ci ssh-gateway reset-admin --help | grep -q -- '--confirm USER'
for i in $(seq 1 25); do
  if curl -fsS http://127.0.0.1:3012/healthz | grep -q '"ok":true'; then
    curl -fsSL http://127.0.0.1:3012/ | grep -q 'Sign in'
    curl -fsSL http://127.0.0.1:3012/ | grep -q "+${GITHUB_SHA:0:7}"
    curl -fsS http://127.0.0.1:3013/healthz | grep -q '"ok":true'
    test "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:3012/mcp)" = 404
    test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:3013/)" = 404
    test "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:3013/mcp)" = 401
    curl -fsS -o /dev/null http://127.0.0.1:3012/assets/workspace/main.mjs
    curl -fsS -o /dev/null http://127.0.0.1:3012/assets/styles/main.css
    curl -fsS -o /dev/null http://127.0.0.1:3012/vendor/xterm.js
    curl -fsS -o /dev/null http://127.0.0.1:3012/vendor/fit.js
    curl -fsS -o /dev/null http://127.0.0.1:3012/vendor/xterm.css
    # First boot must bootstrap an admin password without ADMIN_TOKEN.
    bootstrap="$(docker logs ssh-gateway-ci 2>&1 | sed -n 's/^Password: //p' | head -n 1)"
    test "${#bootstrap}" -ge 24
    BOOTSTRAP_PASSWORD="$bootstrap" node -e '
      const password=process.env.BOOTSTRAP_PASSWORD;
      fetch("http://127.0.0.1:3012/api/auth/login",{
        method:"POST",headers:{"content-type":"application/json"},
        body:JSON.stringify({username:"admin",password})
      }).then(async r=>{
        if(!r.ok)throw Error("bootstrap login failed: "+r.status);
        const result=await r.json();
        if(!result.user.must_change)throw Error("First login must require password change");
      }).catch(e=>{console.error(e.message);process.exit(1)});
    '
    exit 0
  fi
  sleep 1
done
echo 'Container did not become healthy; bootstrap logs are intentionally withheld.' >&2
docker inspect --format='status={{.State.Status}} exit={{.State.ExitCode}}' ssh-gateway-ci || true
exit 1
