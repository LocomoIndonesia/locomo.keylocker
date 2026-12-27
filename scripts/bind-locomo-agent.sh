#!/usr/bin/env bash
# Bind locomo.keylocker Agent Capability Token (lkl_tok_...) safely via file_0600_ref
# and register locomo.keylocker in locomo.agent OS Service Registry (LIVE :8000 & DEV :8100).
set -euo pipefail

umask 077

LIVE_SECRET_DIR="${HOME}/.locomo.agent/secrets"
DEV_SECRET_DIR="${HOME}/.locomo.agent-dev/secrets"
LIVE_TOKEN_FILE="${LIVE_SECRET_DIR}/keylocker.token"
DEV_TOKEN_FILE="${DEV_SECRET_DIR}/keylocker.token"

echo "=== Bind locomo.keylocker -> locomo.agent (Zero-Exposure) ==="
if [[ -f "$LIVE_TOKEN_FILE" && "${1:-}" != "--rotate" ]]; then
  echo "[OK] Menggunakan token 0600 yang sudah tersimpan di $LIVE_TOKEN_FILE"
  cp -f "$LIVE_TOKEN_FILE" "$DEV_TOKEN_FILE"
  chmod 600 "$DEV_TOKEN_FILE"
else
  read -rsp "Tempel Agent Capability Token (lkl_tok_...): " LKL_TOKEN
  echo ""

  # Trim whitespace/CR without echoing
  LKL_TOKEN="$(printf '%s' "$LKL_TOKEN" | tr -d '[:space:]')"
  if [[ -z "$LKL_TOKEN" || "$LKL_TOKEN" != lkl_tok_* ]]; then
    echo "[ERROR] Token tidak valid: harus diawali 'lkl_tok_'." >&2
    exit 1
  fi

  # 1. Simpan ke file 0600 (LIVE & DEV)
  mkdir -p "$LIVE_SECRET_DIR" "$DEV_SECRET_DIR"
  chmod 700 "$LIVE_SECRET_DIR" "$DEV_SECRET_DIR"

  printf '%s' "$LKL_TOKEN" > "$LIVE_TOKEN_FILE"
  printf '%s' "$LKL_TOKEN" > "$DEV_TOKEN_FILE"
  chmod 600 "$LIVE_TOKEN_FILE" "$DEV_TOKEN_FILE"
  unset LKL_TOKEN

  echo "[OK] Token tersimpan (mode 0600):"
  echo "     - $LIVE_TOKEN_FILE"
  echo "     - $DEV_TOKEN_FILE"
fi

# 2. Verifikasi KeyLocker health & token metadata (zero-plaintext)
echo "[CHECK] Memeriksa kesehatan locomo.keylocker (:8250)..."
curl -sf "http://127.0.0.1:8250/health" | python3 -c "import sys,json; d=json.load(sys.stdin); print('     health:', d['status'], '| vault_unlocked:', d['vault_unlocked'])"

TOKEN_VAL="$(cat "$LIVE_TOKEN_FILE")"
HTTP_META="$(curl -s -o /tmp/lkl_meta.json -w '%{http_code}' -H "Authorization: Bearer ${TOKEN_VAL}" "http://127.0.0.1:8250/v1/secrets/metadata")"
unset TOKEN_VAL

if [[ "$HTTP_META" != "200" ]]; then
  echo "[WARN] /v1/secrets/metadata mengembalikan HTTP $HTTP_META (pastikan vault sudah di-unlock di http://locomo-keylocker.localhost)."
  cat /tmp/lkl_meta.json || true
  rm -f /tmp/lkl_meta.json
  exit 1
fi
echo "[OK] Token terverifikasi oleh KeyLocker (HTTP 200). Daftar handle simbolik terbaca:"
python3 - <<'PY'
import json
d = json.load(open("/tmp/lkl_meta.json"))
items = d.get("items") or d.get("secrets") or d.get("metadata") or (d if isinstance(d, list) else [])
if not items:
    print("   (belum ada item di section token ini, keys:", list(d.keys()) if isinstance(d, dict) else type(d).__name__, ")")
for it in items:
    if isinstance(it, dict):
        ref = it.get("ref") or it.get("handle") or it.get("symbolic_ref") or it.get("title") or it.get("name")
        itype = it.get("item_type") or it.get("type") or ""
        print(f"   - {ref} [{itype}]")
PY
rm -f /tmp/lkl_meta.json

# 3. Registrasi, Approve & Sync ke locomo.agent (LIVE :8000 & DEV :8100)
PAYLOAD='{
  "service_id": "id.locomo.keylocker",
  "slug": "keylocker",
  "display_name": "Locomo KeyLocker Vault & Courier",
  "service_kind": "mcp_server",
  "origin": "first_party",
  "trust_tier": 3,
  "version": "1.0.0-alpha.0",
  "transport_protocol": "mcp_streamable_http",
  "base_url": "http://locomo-keylocker:8250",
  "mcp_endpoint": "/mcp",
  "manifest_endpoint": "/mcp/manifest",
  "health_endpoint": "/health",
  "auth_mode": "file_0600_ref",
  "auth_header": "Authorization",
  "auth_prefix": "Bearer ",
  "auth_ref": "file:/etc/locomo/keylocker.token",
  "namespace_prefix": "keylocker",
  "deduplicate_prefix": true,
  "expose_mode": "eager"
}'

for C in locomo-gateway locomo-dev-gateway; do
  if docker ps --format '{{.Names}}' | grep -qx "$C"; then
    docker exec "$C" mkdir -p /etc/locomo
    docker exec "$C" chmod 700 /etc/locomo
    docker cp "$LIVE_TOKEN_FILE" "${C}:/etc/locomo/keylocker.token"
    docker exec "$C" chown 0:0 /etc/locomo/keylocker.token
    docker exec "$C" chmod 600 /etc/locomo/keylocker.token
  fi
done

for PORT in 8000 8100; do
  if curl -sf "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1; then
    echo "[SYNC] Mendaftarkan keylocker ke locomo.agent :${PORT}..."
    curl -sf -X POST "http://127.0.0.1:${PORT}/registry/services" \
      -H "Content-Type: application/json" -H "X-Agent-Name: cli-bind" \
      -d "$PAYLOAD" >/dev/null || true
    curl -sf -X PUT "http://127.0.0.1:${PORT}/registry/services/keylocker" \
      -H "Content-Type: application/json" -H "X-Agent-Name: cli-bind" \
      -d '{"auth_mode":"file_0600_ref","auth_ref":"file:/etc/locomo/keylocker.token"}' >/dev/null || true
    curl -sf -X POST "http://127.0.0.1:${PORT}/registry/services/keylocker/approve" \
      -H "Content-Type: application/json" -H "X-Agent-Name: cli-bind" \
      -d '{"approve_pending_schema":true,"activate":true,"expose_mode":"eager"}' >/dev/null
    curl -sf -X POST "http://127.0.0.1:${PORT}/registry/services/keylocker/bindings" \
      -H "Content-Type: application/json" -H "X-Agent-Name: cli-bind" \
      -d '{"project_code":"locomo-factory","allowed_tools":["*"],"denied_tools":[],"rate_limit_per_min":60,"is_enabled":true}' >/dev/null || true
    curl -sf -X POST "http://127.0.0.1:${PORT}/registry/services/keylocker/sync" \
      -H "X-Agent-Name: cli-bind" | python3 -c 'import sys,json; d=json.load(sys.stdin); st=d.get("status"); tc=d.get("tools_synced", d.get("tool_count")); print(f"     :{sys.argv[1]} synced -> status={st}, tools={tc}")' "$PORT"
  fi
done

echo "=== SELESAI! locomo.agent siap memakai handle lkl://... via MCP keylocker__* ==="
