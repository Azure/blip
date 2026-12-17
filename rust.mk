# Shared by the Rust projects. A trailing ## adds a target to `make help`.
.PHONY: help build release check msrv fmt fmt-check lint test

help:
	@awk -F ':.*## ' '/^[a-z0-9-]+:.*## / {printf "  %-16s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## Build in debug mode
	cargo build --locked

release: ## Build in release mode
	cargo build --release --locked

check: ## Type-check all Rust targets
	cargo check --locked --all-targets

msrv: ## Check all targets with the minimum supported Rust toolchain
	cargo +1.89.0 check --locked --all-targets

fmt: ## Format Rust sources in place
	cargo fmt --all

fmt-check: ## Check Rust formatting without editing files
	cargo fmt --all --check

lint: fmt-check ## Check formatting, Clippy and project scripts where applicable
	cargo clippy --locked --all-targets -- -D warnings

test: ## Run the Rust tests
	cargo test --locked
