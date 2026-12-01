#!/usr/bin/env bash
#
# verify.sh — run FastXSS's CI checks locally, inside containers.
#
# CI (.github/workflows/ci.yml) runs two gates: `cargo test --locked` and the
# cargo-deny licence check. On this Windows workstation Smart App Control
# blocks freshly built native binaries (cargo's test executables, build
# scripts), so the checks can't run directly. This script runs them in the
# same pinned images and tool versions CI uses, so a local pass means the
# same thing CI's does.
#
# It runs on Git Bash (Windows, Docker Desktop) and on Linux. It runs one
# container at a time, each capped at 4 GiB, and never starts a compose stack.
#
# Usage:
#   scripts/verify.sh              # both checks
#   scripts/verify.sh test         # just cargo test --locked
#   scripts/verify.sh licences     # just the cargo-deny licence check
#
# Exit code: 0 if every check it ran passed, non-zero otherwise.

set -u

# ── Pins (match .github/workflows/ci.yml) ────────────────────────────────
# The toolchain Kanine builds FastXSS with (backend/Dockerfile RUST_VERSION).
RUST_IMAGE_TAG="rust:1.99.1-slim-trixie"
# Pin by digest too, so a moved tag can't change the toolchain: the
# multi-platform index digest of the tag, from
# `docker buildx imagetools inspect rust:1.99.1-slim-trixie`. Set it empty to
# use the tag alone.
RUST_IMAGE_DIGEST="sha256:f6c4a35d21dbb3c89d7a8d056c193e94fc09037f2b58dd858b09c39a47dd02d7"
# cargo-deny, as CI installs it (the licences job).
CARGO_DENY_VERSION="0.20.2"
CARGO_DENY_SHA256="9f12ed4c49936e09b48bf862b595cde2fe64fcbd9d74dfacac6131ca824c8d5f"

MEM_LIMIT="4g"
VOL_REGISTRY="fastxss-verify-cargo-registry"
VOL_TARGET="fastxss-verify-target"

# ── Locations ────────────────────────────────────────────────────────────
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_dir="$(cd "$script_dir/.." && pwd)"

# Docker Desktop on Windows needs a Windows path for a bind mount, and MSYS
# would rewrite a leading /src. On Git Bash, `pwd -W` gives C:/... ; elsewhere
# the POSIX path is right. Every docker call is prefixed with
# MSYS_NO_PATHCONV=1 so MSYS leaves the in-container paths alone.
case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*)
        is_windows=1
        repo_mount="$(cd "$repo_dir" && pwd -W)"
        ;;
    *)
        is_windows=0
        repo_mount="$repo_dir"
        ;;
esac

docker() { MSYS_NO_PATHCONV=1 command docker "$@"; }

RUST_IMAGE="$RUST_IMAGE_TAG"
if [[ -n "$RUST_IMAGE_DIGEST" ]]; then
    RUST_IMAGE="${RUST_IMAGE_TAG%%:*}@${RUST_IMAGE_DIGEST}"
fi

# ── Helpers ──────────────────────────────────────────────────────────────
log()  { printf '%s\n' "==> $*"; }
fail() { printf '%s\n' "error: $*" >&2; }

# A pass/fail line and running status, printed at the end.
declare -a RESULTS=()
overall=0

record() { # name exit_code
    local name="$1" code="$2" word="PASS"
    [[ "$code" -eq 0 ]] || { word="FAIL"; overall=1; }
    RESULTS+=("$(printf '%-10s %-4s exit=%s' "$name" "$word" "$code")")
}

require_docker() {
    if ! command -v docker >/dev/null 2>&1; then
        fail "docker is not on PATH. Install Docker Desktop (Windows) or Docker (Linux)."
        exit 2
    fi
    if ! docker info >/dev/null 2>&1; then
        fail "the Docker daemon isn't reachable. Start Docker Desktop / the docker service."
        exit 2
    fi
}

ensure_volumes() {
    docker volume create "$VOL_REGISTRY" >/dev/null
    docker volume create "$VOL_TARGET" >/dev/null
}

# ── Check: cargo test --locked ───────────────────────────────────────────
# Repo mounted read-only; artifacts go to a target volume, the crate registry
# to its own volume so a second run doesn't re-download. pkg-config/libssl-dev
# are the same packages CI's test job installs for reqwest's native TLS.
run_test() {
    log "cargo test --locked  (in $RUST_IMAGE)"
    docker run --rm \
        --memory="$MEM_LIMIT" \
        -v "${repo_mount}:/src:ro" \
        -v "${VOL_REGISTRY}:/usr/local/cargo/registry" \
        -v "${VOL_TARGET}:/target" \
        -e CARGO_TARGET_DIR=/target \
        -e CARGO_NET_RETRY=5 \
        -w /src \
        "$RUST_IMAGE" \
        sh -euc '
            export DEBIAN_FRONTEND=noninteractive
            apt-get update >/dev/null
            apt-get install -y --no-install-recommends pkg-config libssl-dev >/dev/null
            rustc --version
            cargo --version
            cargo test --locked
        '
    record "test" "$?"
}

# ── Check: cargo-deny licences ───────────────────────────────────────────
# Mirrors CI's licences job: the declared-licence check on Cargo.toml, then
# `cargo deny --locked check licenses` with the pinned, checksum-verified
# cargo-deny. cargo-deny only reads, so /src stays read-only; it reuses the
# registry volume to resolve the graph.
run_licences() {
    log "cargo-deny licence check  (cargo-deny ${CARGO_DENY_VERSION}, in $RUST_IMAGE)"
    docker run --rm \
        --memory="$MEM_LIMIT" \
        -v "${repo_mount}:/src:ro" \
        -v "${VOL_REGISTRY}:/usr/local/cargo/registry" \
        -e CARGO_DENY_VERSION="$CARGO_DENY_VERSION" \
        -e CARGO_DENY_SHA256="$CARGO_DENY_SHA256" \
        -w /src \
        "$RUST_IMAGE" \
        sh -euc '
            # L-1: FastXSS declares its licence in Cargo.toml (not a bare file).
            if ! grep -Eq "^license[[:space:]]*=" Cargo.toml; then
                echo "Cargo.toml: package.license is missing (L-1 requires it)." >&2
                exit 1
            fi
            echo "Declared licence: $(grep -E "^license[[:space:]]*=" Cargo.toml)"

            export DEBIAN_FRONTEND=noninteractive
            apt-get update >/dev/null
            apt-get install -y --no-install-recommends curl ca-certificates tar >/dev/null

            name="cargo-deny-${CARGO_DENY_VERSION}-x86_64-unknown-linux-musl"
            tmp="$(mktemp -d)"
            curl -fsSL --proto "=https" --tlsv1.2 -o "$tmp/cd.tar.gz" \
                "https://github.com/EmbarkStudios/cargo-deny/releases/download/${CARGO_DENY_VERSION}/${name}.tar.gz"
            echo "${CARGO_DENY_SHA256}  $tmp/cd.tar.gz" | sha256sum -c -
            tar -xzf "$tmp/cd.tar.gz" -C "$tmp"
            install -m 0755 "$tmp/${name}/cargo-deny" /usr/local/bin/cargo-deny
            cargo-deny --version

            cargo-deny --locked check licenses
        '
    record "licences" "$?"
}

# ── Main ─────────────────────────────────────────────────────────────────
main() {
    local what="${1:-all}"
    require_docker
    ensure_volumes

    case "$what" in
        test)     run_test ;;
        licences) run_licences ;;
        all)      run_test; run_licences ;;
        *)
            fail "unknown check '$what' (use: test | licences | all)"
            exit 2
            ;;
    esac

    echo
    log "Summary"
    for line in "${RESULTS[@]}"; do
        printf '    %s\n' "$line"
    done
    if [[ "$overall" -eq 0 ]]; then
        log "all checks passed"
    else
        log "one or more checks failed"
    fi
    exit "$overall"
}

main "$@"
