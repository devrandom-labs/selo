# Selo development and verification recipes (run inside `nix develop`).

# Fast local verification gate before pushing a PR.
local-gate:
    bash architecture/step.sh
    cargo fmt --all -- --check
    cargo check --locked -p selo-verify -p selo-core -p selo-schemas --no-default-features
    cargo build --locked -p selo-verify -p selo-core -p selo-schemas --no-default-features --target wasm32-unknown-unknown
    cargo test --locked --workspace --all-targets
    cargo test --locked -p selo-node --features postgres --test postgres_store_conformance
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
    bash architecture/layer-isolation.sh

# Full Nix CI gate.
gate:
    nix flake check -L

# Show ready backlog for one lane (`identity`, `network`, or `nix`).
backlog lane:
    @bash -euo pipefail -c 'source architecture/project.env; bash architecture/board.sh | jq -r --arg lane "{{lane}}" --arg mode status --arg skip "" --arg assignee "$HARNESS_ASSIGNEE" --arg repository "$HARNESS_REPO" --arg streams "$HARNESS_LANE_STREAMS" -f architecture/backlog.jq'

# Show status of all lanes and shared global quota ledger.
status:
    @bash architecture/lane.sh status
    @bash architecture/budget.sh status
