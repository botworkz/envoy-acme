.PHONY: fmt clippy build test coverage check integration up down logs

fmt:
	cargo fmt --all

clippy:
	cargo clippy --workspace --all-targets -- -D warnings

build:
	cargo build --release --target=x86_64-unknown-linux-gnu -p envoy_acme

test:
	cargo test --workspace

coverage:
	cargo tarpaulin

check: fmt clippy test

integration:
	./test/integration.sh

up:
	docker compose up --build -d

down:
	docker compose down -v

logs:
	docker compose logs -f --tail=200
