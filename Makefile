.PHONY: fmt clippy build test coverage check up down logs

fmt:
cargo fmt --all

clippy:
cargo clippy --workspace --all-targets -- -D warnings

build:
cargo build --release --target=x86_64-unknown-linux-gnu -p envoy_acme

test:
cargo test --workspace

coverage:
# Configuration lives in tarpaulin.toml (canonical `[report]`
# profile); see CONTRIBUTING.md "Coverage exclusions" for the
# exclusion policy.
cargo tarpaulin

check: fmt clippy test

up:
docker compose up --build -d

down:
docker compose down -v

logs:
docker compose logs -f --tail=200
