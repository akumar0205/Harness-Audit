#!/usr/bin/env bash
# Exercises real containers, with a synthetic IdP on a disposable network.
set -euo pipefail
cd "$(dirname "$0")/.."
tag="harness-acceptance-$$"
tmp="$(mktemp -d /tmp/harness-acceptance.XXXXXX)"
cleanup() {
  if [[ "$?" != 0 ]]; then
    for name in idp oauth app caddy db devices; do
      docker logs --tail 20 "$tag-$name" || true
    done
  fi
  docker rm -f -v "$tag-devices" "$tag-idp" "$tag-oauth" "$tag-app" "$tag-caddy" "$tag-db" >/dev/null 2>&1 || true
  docker network rm "$tag" "$tag-db-net" >/dev/null 2>&1 || true
  rm -f "$tmp/harness-audit.cdx.json" "$tmp/Caddyfile" "$tmp/fleet.dump" "$tmp/root.crt" "$tmp/harness-audit.pyz"
  rm -f "$tmp"/device-* "$tmp"/DeviceCaddyfile
  rmdir "$tmp"
}
trap cleanup EXIT
db_uri="postgresql://harness:fixture-db@$tag-db/harness"
gateway="fixture-gateway-secret-not-production"
docker build -q -f deploy/Dockerfile -t harness-audit-acceptance .
python3 deploy/package_collector.py --output "$tmp/harness-audit.pyz" >/dev/null
chmod 644 "$tmp/harness-audit.pyz"
docker network create "$tag" >/dev/null
docker network create --internal "$tag-db-net" >/dev/null
docker run -d --name "$tag-db" --network "$tag-db-net" -e POSTGRES_USER=harness \
  -e POSTGRES_PASSWORD=fixture-db -e POSTGRES_DB=harness postgres:17-alpine >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$tag-db" pg_isready -h localhost -U harness -d harness >/dev/null; then break; fi
  sleep 1
done
docker run -d --name "$tag-idp" --network "$tag" --network-alias oidc.test \
  -v "$PWD/tests:/verification:ro" node:22-alpine node /verification/oidc-fixture.cjs >/dev/null
docker run -d --name "$tag-oauth" --network "$tag" --network-alias oauth2 \
  -e OAUTH2_PROXY_PROVIDER=oidc -e OAUTH2_PROXY_OIDC_ISSUER_URL=http://oidc.test:8080 \
  -e OAUTH2_PROXY_CLIENT_ID=harness-audit-test -e OAUTH2_PROXY_CLIENT_SECRET=fixture-secret \
  -e OAUTH2_PROXY_COOKIE_SECRET=abcdefghijklmnopqrstuvwxyzABCDEF -e OAUTH2_PROXY_EMAIL_DOMAINS=example.test \
  -e OAUTH2_PROXY_ALLOWED_GROUPS=harness-soc -e OAUTH2_PROXY_SCOPE="openid profile email groups" \
  -e OAUTH2_PROXY_INSECURE_OIDC_SKIP_NONCE=false -e OAUTH2_PROXY_CODE_CHALLENGE_METHOD=S256 \
  -e OAUTH2_PROXY_REDIRECT_URL=https://audit.test/oauth2/callback -e OAUTH2_PROXY_HTTP_ADDRESS=0.0.0.0:4180 \
  -e OAUTH2_PROXY_REVERSE_PROXY=true -e OAUTH2_PROXY_COOKIE_SECURE=true \
  -e OAUTH2_PROXY_COOKIE_EXPIRE=1h -e OAUTH2_PROXY_COOKIE_SAMESITE=lax -e OAUTH2_PROXY_REQUEST_LOGGING=false \
  -e OAUTH2_PROXY_PASS_USER_HEADERS=true -e OAUTH2_PROXY_PASS_BASIC_AUTH=false \
  -e OAUTH2_PROXY_SKIP_PROVIDER_BUTTON=true -e OAUTH2_PROXY_UPSTREAMS=http://app:8090/ \
  quay.io/oauth2-proxy/oauth2-proxy:v7.15.1 >/dev/null
# Disposable client CA and certificate for device provisioning.
openssl req -new -newkey rsa:2048 -nodes -x509 -days 1 -subj "/CN=FixtureCA" \
  -keyout "$tmp/device-ca.key" -out "$tmp/device-ca.pem" 2>/dev/null
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=FixtureDevice" \
  -keyout "$tmp/device-key" -out "$tmp/device-csr" 2>/dev/null
openssl x509 -req -in "$tmp/device-csr" -CA "$tmp/device-ca.pem" -CAkey "$tmp/device-ca.key" \
  -set_serial 123 -days 1 -out "$tmp/device-crt" 2>/dev/null
cat "$tmp/device-crt" "$tmp/device-key" > "$tmp/device-client"
fingerprint="$(openssl x509 -in "$tmp/device-crt" -outform DER | openssl dgst -sha256 | awk '{print $NF}')"
device_secret="separate-fixture-secret-for-device-tests"
docker create --name "$tag-app" --network "$tag" --network-alias app \
  --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
  -e HARNESS_DEVICES="{\"$fingerprint\":\"synthetic-device\"}" -e HARNESS_DEVICE_SECRET="$device_secret" \
  -e HARNESS_DATABASE="$db_uri" -e HARNESS_ORIGIN=https://audit.test \
  -e HARNESS_GATEWAY_TOKEN="$gateway" -e HARNESS_ADMINS=admin@example.test \
  -e HARNESS_VIEWER_GROUP=harness-soc harness-audit-acceptance >/dev/null
docker network connect "$tag-db-net" "$tag-app"
docker start "$tag-app" >/dev/null
# The private acceptance network uses Caddy's local CA instead of public ACME.
{ printf '{\n  local_certs\n}\n'; cat deploy/Caddyfile; } > "$tmp/Caddyfile"
chmod 644 "$tmp/Caddyfile"
docker run -d --name "$tag-caddy" --network "$tag" --network-alias audit.test \
  -e HARNESS_HOST=audit.test -e HARNESS_GATEWAY_TOKEN="$gateway" \
  -v "$tmp/Caddyfile:/etc/caddy/Caddyfile:ro" caddy:2-alpine >/dev/null
for _ in $(seq 1 30); do
  if docker cp "$tag-caddy:/data/caddy/pki/authorities/local/root.crt" "$tmp/root.crt" 2>/dev/null &&
      docker exec "$tag-app" python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8090/healthz')" >/dev/null 2>&1; then break; fi
  sleep 1
done
chmod 644 "$tmp/root.crt"
docker run --rm --network "$tag" -v "$PWD/tests:/verification:ro" -v "$tmp/root.crt:/ca.crt:ro" \
  -v "$tmp/harness-audit.pyz:/collector.pyz:ro" \
  harness-audit-acceptance python /verification/production_acceptance.py /ca.crt /collector.pyz
docker run --rm --network "$tag-db-net" -e PYTHONPATH=/app -e HARNESS_TEST_ROOT=/app -e HARNESS_TEST_POSTGRES="$db_uri" \
  -v "$PWD/tests:/verification:ro" harness-audit-acceptance python -m unittest discover -s /verification -v
{ printf '{\n  local_certs\n}\n'; cat deploy/DeviceCaddyfile; } > "$tmp/DeviceCaddyfile"
docker run -d --name "$tag-devices" --network "$tag" --network-alias devices.test \
  -e HARNESS_DEVICE_HOST=devices.test -e HARNESS_DEVICE_SECRET="$device_secret" \
  -v "$tmp/DeviceCaddyfile:/etc/caddy/Caddyfile:ro" -v "$tmp/device-ca.pem:/etc/caddy/device-ca.pem:ro" caddy:2-alpine >/dev/null
for _ in $(seq 1 30); do
  if docker cp "$tag-devices:/data/caddy/pki/authorities/local/root.crt" "$tmp/device-root" 2>/dev/null; then break; fi
  sleep 1
done
docker run --rm --network "$tag" --user 0 -e SSL_CERT_FILE=/ca.crt -v "$tmp/device-root:/ca.crt:ro" \
  -v "$tmp/device-client:/client.pem:ro" -v "$tmp/harness-audit.pyz:/collector.pyz:ro" \
  harness-audit-acceptance python /collector.pyz --state /tmp/enrollment run --device-server https://devices.test \
  --certificate /client.pem --workspace-only --workspace /app/examples/workspace
docker exec "$tag-db" pg_dump -U harness -Fc harness > "$tmp/fleet.dump"
docker exec "$tag-db" createdb -U harness harness_restore
docker exec -i "$tag-db" pg_restore -U harness -d harness_restore < "$tmp/fleet.dump"
for database in harness harness_restore; do
  docker exec "$tag-db" psql -U harness -d "$database" -tAc \
    "SELECT COUNT(*) FROM findings; SELECT COUNT(*) FROM audit_events; SELECT COUNT(*) FROM endpoints; SELECT COUNT(*) FROM finding_events; SELECT position FROM finding_event_cursor;"
done | awk 'NR<=5 {a[NR]=$0} NR>5 && $0!=a[NR-5] {exit 1} END {if (NR!=10 || a[1]<1 || a[2]<1 || a[3]<1 || a[4]<1 || a[5]<1) exit 1}'
printf 'Verified PostgreSQL backup and restore into a separate database.\n'
