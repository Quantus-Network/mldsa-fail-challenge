#!/usr/bin/env bash
# Run the same clippy command as CI (see .github/workflows/ci.yml)
set -euo pipefail

taplo format
# Same nightly pin as .github/workflows/ci.yml (Format and clippy).
cargo +nightly-2026-08-31 fmt --all
# No --all-features: it would enable bench-worker/submission feature and build contestant code.
cargo clippy --workspace --all-targets --locked -- -D warnings

