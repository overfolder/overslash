#!/usr/bin/env bash
#
# Every binary must install the post-quantum TLS provider before it builds a
# TLS client: `overslash_tls::install_default_provider()` as the first thing
# in `main` (D-NEXT, crates/overslash-tls). A binary that forgets falls back
# to whatever each library picks — ureq picks ring, which has no ML-KEM — so
# its handshakes are classical X25519 and harvest-now-decrypt-later applies.
#
# Checks every Rust file under a crate's `src/` that defines `fn main`. A
# binary with no TLS at all goes on the allowlist below, with the reason.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# path → why it needs no provider.
declare -A ALLOW=(
    ["tests/mock-target/src/main.rs"]="plain-HTTP test target; links no TLS client"
)

fail=0
while IFS= read -r file; do
    if [[ -n "${ALLOW[$file]:-}" ]]; then
        continue
    fi
    if ! grep -q 'overslash_tls::install_default_provider()' "$file"; then
        echo "error: $file defines fn main but never calls overslash_tls::install_default_provider()" >&2
        fail=1
    fi
done < <(git ls-files 'crates/*/src/*.rs' 'crates/*/src/**/*.rs' 'tests/*/src/*.rs' 'tests/*/src/**/*.rs' \
    | sort -u \
    | xargs grep -lE '^\s*(pub\s+)?(async\s+)?fn\s+main\s*\(' || true)

for file in "${!ALLOW[@]}"; do
    if [[ ! -f "$file" ]]; then
        echo "error: allowlisted $file no longer exists; drop it from scripts/check-tls-install.sh" >&2
        fail=1
    fi
done

if [[ $fail -ne 0 ]]; then
    echo "Add \`overslash_tls::install_default_provider();\` as the first statement of main (and an overslash-tls dependency)." >&2
    exit 1
fi
echo "ok: every binary installs the post-quantum TLS provider"
