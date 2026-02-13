#!/usr/bin/env bash
set -euo pipefail

cd ~/SecurityOperations/Tools/exposure-scanner

echo "[*] Patching Rust sources to never decode NULL into String…"

# Patch all files that do: let foo: String = row.get(0)...
if command -v rg >/dev/null 2>&1; then
  mapfile -t FILES < <(rg -l ':\s*String\s*=\s*row\.get\(' src || true)
else
  mapfile -t FILES < <(grep -RIlE ':\s*String\s*=\s*row\.get\(' src || true)
fi

for f in "${FILES[@]}"; do
  # 1) Indexed get(...) with unwrap_or_default()
  perl -0777 -i -pe '
    s/let\s+(\w+)\s*:\s*String\s*=\s*row\.get\((\d+)\)\.unwrap_or_default\(\)\s*;/
      let $1: String = row.get::<Option<String>, _>($2).flatten().unwrap_or_default();
    /gmx
  ' "$f"

  # 2) Indexed get(...) with unwrap_or(<expr>)
  perl -0777 -i -pe '
    s/let\s+(\w+)\s*:\s*String\s*=\s*row\.get\((\d+)\)\.unwrap_or\(([^;]+)\)\s*;/
      let $1: String = row.get::<Option<String>, _>($2).flatten().unwrap_or($3);
    /gmx
  ' "$f"

  # 3) Indexed get(...) WITHOUT unwrap_* (rare, but fatal if NULL)
  perl -0777 -i -pe '
    s/let\s+(\w+)\s*:\s*String\s*=\s*row\.get\((\d+)\)\s*;/
      let $1: String = row.get::<Option<String>, _>($2).flatten().unwrap_or_default();
    /gmx
  ' "$f"

  # 4) Named get("col") with unwrap_or_default()
  perl -0777 -i -pe '
    s/let\s+(\w+)\s*:\s*String\s*=\s*row\.get\("([^"]+)"\)\.unwrap_or_default\(\)\s*;/
      let $1: String = row.get::<Option<String>, _>("$2").flatten().unwrap_or_default();
    /gmx
  ' "$f"

  # 5) Named get("col") WITHOUT unwrap_* (rare, but fatal if NULL)
  perl -0777 -i -pe '
    s/let\s+(\w+)\s*:\s*String\s*=\s*row\.get\("([^"]+)"\)\s*;/
      let $1: String = row.get::<Option<String>, _>("$2").flatten().unwrap_or_default();
    /gmx
  ' "$f"
done

echo "[*] Updating /usr/local/bin/exposure wrapper to default RUST_BACKTRACE=1…"
sudo tee /usr/local/bin/exposure >/dev/null <<'WRAP'
#!/usr/bin/env bash
set -euo pipefail

# Keep state in the real user's home even when invoked via sudo.
REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6)"
export HOME="$REAL_HOME"
export XDG_STATE_HOME="$REAL_HOME/.local/state"

# Default to backtraces (can override by exporting RUST_BACKTRACE=0 if you really want).
export RUST_BACKTRACE="${RUST_BACKTRACE:-1}"

exec /usr/local/bin/exposure-scanner "$@"
WRAP
sudo chmod 0755 /usr/local/bin/exposure

echo "[*] Ensuring sudo preserves EXPOSURE_DB_URL + RUST_BACKTRACE…"
sudo tee /etc/sudoers.d/exposure-scanner >/dev/null <<'SUDOERS'
Defaults env_keep += "EXPOSURE_DB_URL RUST_BACKTRACE"
SUDOERS
sudo chmod 0440 /etc/sudoers.d/exposure-scanner
sudo visudo -cf /etc/sudoers.d/exposure-scanner >/dev/null

echo "[*] Build + install…"
cargo fmt || true
cargo build --release
sudo install -Dm755 ./target/release/exposure-scanner /usr/local/bin/exposure-scanner

echo "[*] Sanity: show remaining risky patterns (should be empty)…"
if command -v rg >/dev/null 2>&1; then
  rg -n ':\s*String\s*=\s*row\.get\(' src || true
else
  grep -RInE ':\s*String\s*=\s*row\.get\(' src || true
fi

echo "[+] Done. Now run:"
echo "    sudo -E /usr/local/bin/exposure --verbose"
