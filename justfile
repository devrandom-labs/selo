# Selo development and verification recipes (run inside `nix develop`).

# Fast local verification gate before pushing a PR.
local-gate:
    bash architecture/step.sh
    cargo fmt --all -- --check
    cargo check --locked -p selo-verify -p selo-core --no-default-features
    cargo build --locked -p selo-verify -p selo-core --no-default-features --target wasm32-unknown-unknown
    cargo test --locked --workspace --all-targets
    cargo test --locked -p selo-node --features postgres --test postgres_store_conformance
    cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
    ! cargo tree -p selo-verify --no-default-features | grep -E "mnesis|tokio|bombay|zenoh|axum|fjall|sqlx|jsonschema"
    ! cargo tree -p selo-core --no-default-features | grep -E "mnesis|tokio|bombay|zenoh|axum|fjall|sqlx|jsonschema"
    ! cargo tree -p selo-bombay | grep -E "axum|fjall|mnesis-postgres|sqlx"
    ! cargo tree -p selo-actors --edges normal,build | grep -E "axum|fjall|mnesis-postgres|sqlx|kms"
    ! cargo tree -p selo-node | grep -E "axum"
    ! cargo tree -p selo-push --edges normal,build | grep -E "axum|fjall|mnesis-fjall|mnesis-postgres|sqlx"
    ! cargo tree -p selo-gateway --edges normal,build | grep -E "fjall|mnesis-fjall|mnesis-postgres|sqlx"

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
