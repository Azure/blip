include ../rust.mk

.PHONY: e2e token

e2e: ## Test against a release Tenon server or an existing TENON_BIN
ifndef TENON_BIN
	cargo build --release --locked --manifest-path ../tenon/Cargo.toml --bin tenon
endif
	TENON_BIN="$${TENON_BIN:-$${CARGO_TARGET_DIR:-$$PWD/../tenon/target}/release/tenon}" \
		cargo test --locked --test e2e

token: ## Build the workload identity token example
	cargo build --release --locked --example token
