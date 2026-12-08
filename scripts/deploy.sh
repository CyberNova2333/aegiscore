#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# AegisCore one-click local Linux deployment and provisioning script.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
CLI_JS="$REPO_DIR/scripts/aegis-cli.mjs"
SERVICE_TPL="$REPO_DIR/scripts/templates/aegis-core.service.tpl"

STATE_DIR="${AEGIS_STATE_DIR:-$HOME/.aegis-core}"
PYTHON_BIN="${AEGIS_PYTHON_PATH:-}"
INSTALL_CLI=0
INSTALL_SYSTEMD=0
SKIP_INSTALL=0
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/deploy.sh [options]

Provision a local AegisCore runtime environment:
  - Verifies Node.js >= 24 with native TLS 1.3 X25519MLKEM768 & ML-DSA-65 support
  - Installs workspace dependencies, builds the offline console, and updates rpm.json
  - Initializes a private (0700) state directory with distinct gateway & admin vault keys
  - Issues an initial WebUI setup ticket if console authentication is uninitialized
  - Optionally installs ~/.local/bin/aegis-core and a hardened systemd --user unit

Options:
  --state-dir <path>   Target private state directory (default: ~/.aegis-core)
  --python <path>      Optional AEGIS_PYTHON_PATH override for Python workers
  --install-cli        Install executable wrapper at ~/.local/bin/aegis-core
  --install-systemd    Render ~/.config/systemd/user/aegis-core.service
  --skip-install       Skip `pnpm install --frozen-lockfile`
  --dry-run            Print planned steps and exit without writing files or state
  -h, --help           Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --state-dir)
      [[ $# -ge 2 ]] || { echo "Error: --state-dir requires a value" >&2; exit 2; }
      STATE_DIR="$2"
      shift 2
      ;;
    --python)
      [[ $# -ge 2 ]] || { echo "Error: --python requires a value" >&2; exit 2; }
      PYTHON_BIN="$2"
      shift 2
      ;;
    --install-cli)
      INSTALL_CLI=1
      shift
      ;;
    --install-systemd)
      INSTALL_SYSTEMD=1
      shift
      ;;
    --skip-install)
      SKIP_INSTALL=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

command -v node >/dev/null 2>&1 || { echo "Error: node is required in PATH (>= 24)." >&2; exit 1; }
command -v pnpm >/dev/null 2>&1 || { echo "Error: pnpm is required in PATH (12.x)." >&2; exit 1; }
NODE_BIN="$(command -v node)"

# Resolve absolute STATE_DIR cleanly without requiring it to exist yet
STATE_DIR="$(node -e 'const path=require("node:path"); process.stdout.write(path.resolve(process.argv[1]));' "$STATE_DIR")"

# Preflight: ensure Node >= 24 supports native TLS 1.3 X25519MLKEM768 and ML-DSA-65
node -e '
const crypto = require("node:crypto");
const tls = require("node:tls");
const major = Number(String(process.versions.node || "").split(".")[0]);
if (!Number.isInteger(major) || major < 24) {
  console.error(`Error: Node.js >= 24 is required (found v${process.versions.node}).`);
  process.exit(1);
}
try {
  tls.createSecureContext({ minVersion: "TLSv1.3", maxVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" });
} catch (err) {
  console.error(`Error: Node runtime lacks native TLS 1.3 X25519MLKEM768 support: ${err.message}`);
  process.exit(1);
}
try {
  crypto.generateKeyPairSync("ml-dsa-65");
} catch (err) {
  console.error(`Error: Node runtime lacks native ML-DSA-65 support: ${err.message}`);
  process.exit(1);
}
'

echo "[deploy] Repository:  $REPO_DIR"
echo "[deploy] Node binary: $NODE_BIN ($("$NODE_BIN" -v))"
echo "[deploy] State dir:   $STATE_DIR"
if [[ -n "$PYTHON_BIN" ]]; then
  echo "[deploy] Python bin:  $PYTHON_BIN"
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Planned steps (no changes written):"
  if [[ "$SKIP_INSTALL" -eq 0 ]]; then
    echo "  1. pnpm --dir \"$REPO_DIR\" install --frozen-lockfile"
  else
    echo "  1. (skipped) pnpm install --frozen-lockfile"
  fi
  echo "  2. pnpm --dir \"$REPO_DIR\" run build:console && pnpm --dir \"$REPO_DIR\" run generate:rpm"
  echo "  3. mkdir -p \"$STATE_DIR\" && chmod 0700 \"$STATE_DIR\""
  echo "  4. Check & rotate missing GATEWAY_API_KEY / GATEWAY_ADMIN_API_KEY into 0600 vault (redacted output)"
  echo "  5. Check WebUI auth status; issue 10-minute setup ticket if uninitialized"
  if [[ "$INSTALL_CLI" -eq 1 ]]; then
    echo "  6. Install CLI wrapper at \"$HOME/.local/bin/aegis-core\""
  fi
  if [[ "$INSTALL_SYSTEMD" -eq 1 ]]; then
    echo "  7. Render systemd user unit at \"$HOME/.config/systemd/user/aegis-core.service\""
  fi
  echo "  8. Run aegis-core doctor against \"$STATE_DIR\""
  exit 0
fi

cd "$REPO_DIR"

if [[ "$SKIP_INSTALL" -eq 0 ]]; then
  echo "[deploy] Installing frozen workspace dependencies..."
  pnpm install --frozen-lockfile
fi

echo "[deploy] Building offline console bundle and generating rpm.json..."
pnpm run build:console
pnpm run generate:rpm

echo "[deploy] Initializing private state directory (0700)..."
mkdir -p "$STATE_DIR"
chmod 0700 "$STATE_DIR"

has_vault_key() {
  local unit_id="$1"
  local secret_key="$2"
  local out_json
  out_json="$("$NODE_BIN" "$CLI_JS" secrets list --unit "$unit_id" --state-dir "$STATE_DIR")"
  node -e '
    const data = JSON.parse(process.argv[1]);
    const key = process.argv[2];
    const keys = data?.units?.[0]?.keys || [];
    process.exit(Array.isArray(keys) && keys.includes(key) ? 0 : 1);
  ' "$out_json" "$secret_key"
}

if has_vault_key "gateway-upstream" "GATEWAY_API_KEY"; then
  echo "[deploy] Existing GATEWAY_API_KEY found in vault (preserved)."
else
  echo "[deploy] Generating distinct GATEWAY_API_KEY in 0600 vault..."
  "$NODE_BIN" "$CLI_JS" secrets rotate --target gateway --state-dir "$STATE_DIR" >/dev/null
fi

if has_vault_key "gateway-admin" "GATEWAY_ADMIN_API_KEY"; then
  echo "[deploy] Existing GATEWAY_ADMIN_API_KEY found in vault (preserved)."
else
  echo "[deploy] Generating distinct GATEWAY_ADMIN_API_KEY in 0600 vault..."
  "$NODE_BIN" "$CLI_JS" secrets rotate --target admin --state-dir "$STATE_DIR" >/dev/null
fi

AUTH_LIST_JSON="$("$NODE_BIN" "$CLI_JS" auth list --state-dir "$STATE_DIR")"
AUTH_INITIALIZED="$(node -e 'const d=JSON.parse(process.argv[1]); process.stdout.write(d && d.initialized ? "1" : "0");' "$AUTH_LIST_JSON")"
if [[ "$AUTH_INITIALIZED" == "0" ]]; then
  echo "[deploy] Console authentication not yet initialized; issuing one-time 10-minute setup ticket..."
  INIT_JSON="$("$NODE_BIN" "$CLI_JS" auth init --state-dir "$STATE_DIR")"
  node -e '
    const d = JSON.parse(process.argv[1]);
    console.log(`[deploy] Console setupToken (expires ${d.expiresAt}): ${d.setupToken}`);
  ' "$INIT_JSON"
else
  echo "[deploy] Existing console authentication detected (preserved)."
fi

if [[ "$INSTALL_CLI" -eq 1 ]]; then
  CLI_WRAPPER_DIR="$HOME/.local/bin"
  CLI_WRAPPER_PATH="$CLI_WRAPPER_DIR/aegis-core"
  mkdir -p "$CLI_WRAPPER_DIR"
  node -e '
    const fs = require("node:fs");
    const [wrapperPath, nodeBin, cliJs] = process.argv.slice(1);
    for (const val of [nodeBin, cliJs]) {
      if (/[\r\n]/.test(val)) throw new Error("Newlines are not allowed in CLI wrapper paths");
    }
    const shSingle = s => `\x27${s.replace(/\x27/g, "\x27\\\x27\x27")}\x27`;
    const body = `#!/usr/bin/env bash\nset -euo pipefail\nexec ${shSingle(nodeBin)} ${shSingle(cliJs)} "$@"\n`;
    fs.writeFileSync(wrapperPath, body, { mode: 0o755 });
    fs.chmodSync(wrapperPath, 0o755);
  ' "$CLI_WRAPPER_PATH" "$NODE_BIN" "$CLI_JS"
  echo "[deploy] Installed CLI wrapper: $CLI_WRAPPER_PATH"
fi

if [[ "$INSTALL_SYSTEMD" -eq 1 ]]; then
  [[ -f "$SERVICE_TPL" ]] || { echo "Error: missing template $SERVICE_TPL" >&2; exit 1; }
  SYSTEMD_USER_DIR="$HOME/.config/systemd/user"
  SYSTEMD_UNIT_PATH="$SYSTEMD_USER_DIR/aegis-core.service"
  mkdir -p "$SYSTEMD_USER_DIR"
  node -e '
    const fs = require("node:fs");
    const [tplPath, outPath, repoDir, nodeBin, cliJs, stateDir, pyBin] = process.argv.slice(1);
    for (const val of [repoDir, nodeBin, cliJs, stateDir, pyBin]) {
      if (/[\r\n]/.test(val)) throw new Error("Newlines are not allowed in unit template paths");
    }
    const pctEsc = s => s.replace(/%/g, () => "%%");
    const execQ = s => `"${pctEsc(s).replace(/\\/g, () => "\\\\").replace(/"/g, () => "\\\"").replace(/\$/g, () => "$$")}"`;
    const envQ = s => `"${pctEsc(s).replace(/\\/g, () => "\\\\").replace(/"/g, () => "\\\"")}"`;
    const systemdPath = s => pctEsc(s).replace(/\\/g, () => "\\\\").replace(/ /g, () => "\\x20");
    const pyLine = pyBin
      ? `Environment=${envQ(`AEGIS_PYTHON_PATH=${pyBin}`)}`
      : "# AEGIS_PYTHON_PATH defaults to system python3";
    let text = fs.readFileSync(tplPath, "utf8");
    text = text
      .replaceAll("__REPO_DIR__", () => systemdPath(repoDir))
      .replaceAll("__NODE_BIN__", () => execQ(nodeBin))
      .replaceAll("__CLI_JS__", () => execQ(cliJs))
      .replaceAll("__STATE_DIR__", () => execQ(stateDir))
      .replaceAll("__PYTHON_ENV_LINE__", () => pyLine);
    fs.writeFileSync(outPath, text, { mode: 0o644 });
  ' "$SERVICE_TPL" "$SYSTEMD_UNIT_PATH" "$REPO_DIR" "$NODE_BIN" "$CLI_JS" "$STATE_DIR" "$PYTHON_BIN"
  echo "[deploy] Rendered systemd user unit: $SYSTEMD_UNIT_PATH"
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl --user daemon-reload >/dev/null 2>&1; then
      echo "[deploy] Reloaded systemd --user daemon (enable with: systemctl --user enable --now aegis-core.service)"
    else
      echo "[deploy] Warning: systemctl --user daemon-reload unavailable (no active user D-Bus session)."
    fi
  fi
fi

echo "[deploy] Running environment diagnostics (aegis-core doctor)..."
DOCTOR_ARGS=(doctor --state-dir "$STATE_DIR")
if [[ -n "$PYTHON_BIN" ]]; then
  DOCTOR_ARGS+=(--python "$PYTHON_BIN")
fi
"$NODE_BIN" "$CLI_JS" "${DOCTOR_ARGS[@]}"

echo ""
echo "[deploy] Done. Start daemon with:"
if [[ -n "$PYTHON_BIN" ]]; then
  echo "  AEGIS_PYTHON_PATH=\"$PYTHON_BIN\" node \"$CLI_JS\" start --state-dir \"$STATE_DIR\" --require-frozen-rpm"
else
  echo "  node \"$CLI_JS\" start --state-dir \"$STATE_DIR\" --require-frozen-rpm"
fi
