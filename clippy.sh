#!/usr/bin/env bash
# Run the same clippy command as CI (see .github/workflows/ci.yml)
set -euo pipefail

taplo format
cargo +nightly fmt --all
# No --all-features: it would enable bench-worker/submission feature and build contestant code.
cargo clippy --workspace --all-targets --locked -- -D warnings

