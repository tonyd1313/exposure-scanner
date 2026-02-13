#!/usr/bin/env bash
set -euo pipefail

echo "[+] Building exposure-scanner (release)…"
cargo build --release

BIN="./target/release/exposure-scanner"
if [[ ! -x "$BIN" ]]; then
  echo "[-] Build output not found/executable: $BIN"
  exit 1
fi

echo "[+] Installing binaries to /usr/local/bin (system-wide)…"
sudo install -Dm755 "$BIN" /usr/local/bin/exposure-scanner

# ---- Wrapper command: "exposure" ----
# Guarantees:
# - Uses per-user state dir: ~/.local/state/exposure-scanner/
# - Always runs scanner with sudo (but keeps HOME so outputs go to the calling user)
# - Prints the output locations + shows the cat commands + "scan complete"
sudo tee /usr/local/bin/exposure >/dev/null <<'WRAP'
#!/usr/bin/env bash
set -euo pipefail

STATE_DIR="${HOME}/.local/state/exposure-scanner"
DB_PATH="${STATE_DIR}/exposure.db"
JSON_PATH="${STATE_DIR}/findings.json"

mkdir -p "$STATE_DIR"

# Allow user overrides if they want:
#   exposure --db /path --out-json /path
# Default behavior stays in ~/.local/state/exposure-scanner/
ARGS=("$@")

# If caller did not provide --db, inject it.
if [[ " ${ARGS[*]} " != *" --db "* ]]; then
  ARGS=(--db "$DB_PATH" "${ARGS[@]}")
fi

# If caller did not provide --out-json, inject it.
if [[ " ${ARGS[*]} " != *" --out-json "* ]]; then
  ARGS=(--out-json "$JSON_PATH" "${ARGS[@]}")
fi

# If caller did not provide --verbose, inject it (your preference).
if [[ " ${ARGS[*]} " != *" --verbose "* ]]; then
  ARGS=(--verbose "${ARGS[@]}")
fi

# Run with sudo to capture pid/proc reliably.
# Preserve HOME/USER so DB/JSON are written for the *calling* user, not root.
sudo -E env HOME="$HOME" USER="$USER" /usr/local/bin/exposure-scanner "${ARGS[@]}"

echo
echo "FILES WRITTEN:"
echo "DB : $DB_PATH"
echo "JSON: $JSON_PATH"
echo
echo "cat $DB_PATH"
echo "cat $JSON_PATH"
echo
echo "scan complete"
WRAP
sudo chmod 0755 /usr/local/bin/exposure

# ---- Prevent old user-local installs from shadowing /usr/local/bin ----
# (If you ever created ~/.local/bin/exposure earlier, it can randomly win depending on PATH order.)
rm -f "${HOME}/.local/bin/exposure" "${HOME}/.local/bin/exposure-scanner" 2>/dev/null || true
hash -r 2>/dev/null || true

echo "[+] Verifying…"
echo "[+] command -v exposure -> $(command -v exposure || true)"
echo "[+] type -a exposure"
type -a exposure || true

# Hard fail if wrapper isn't what we want
if [[ "$(command -v exposure || true)" != "/usr/local/bin/exposure" ]]; then
  echo "[-] exposure is not resolving to /usr/local/bin/exposure"
  echo "    Fix your PATH so /usr/local/bin comes before ~/.local/bin"
  exit 1
fi

echo
echo "[+] Setup complete."
echo "   Installed binary : /usr/local/bin/exposure-scanner"
echo "   Wrapper command  : /usr/local/bin/exposure"
echo "   State dir        : ${HOME}/.local/state/exposure-scanner"
echo "   DB path          : ${HOME}/.local/state/exposure-scanner/exposure.db"
echo "   JSON path        : ${HOME}/.local/state/exposure-scanner/findings.json"
echo
echo "Run from anywhere:"
echo "  exposure"
