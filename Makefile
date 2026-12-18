.PHONY: help build check test verify check-generated controllers check-controllers api-docs bootstrap release
CONFIG ?= .deploy.env
export CARGO_TARGET_DIR := $(abspath $(or $(CARGO_TARGET_DIR),target))

help:
	@echo 'build        Build all four Rust packages in debug mode'
	@echo 'check        Check Rust, shell scripts and generated files'
	@echo 'test         Run Rust, Lua and Python tests (including client e2e)'
	@echo 'verify       Check, test and run local Tenon smoke suites'
	@echo 'bootstrap    Start a temporary Azure control plane in .deploy.env'
	@echo 'release      Build, publish and roll out compatible binaries to the .deploy.env target'
	@echo 'controllers  Generate Blip, Mortise and Azure controller manifests'
	@echo 'api-docs     Refresh controller manifests and generate docs/api (Python 3 + PyYAML)'

bootstrap release:
	$(MAKE) -C deploy/azure $@ CONFIG="$(if $(filter /%,$(CONFIG)),,$(CURDIR)/)$(CONFIG)"

build:
	cargo build --workspace --locked

controllers check-controllers:
	$(MAKE) -C blip $@
	$(MAKE) -C mortise $@
	$(MAKE) -C deploy/azure $@

api-docs: controllers
	./generate-api-docs.py

check-generated: check-controllers
	./generate-api-docs.py --check

check: check-generated
	cargo fmt --all --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	$(MAKE) -C tenon shellcheck
	$(MAKE) -C mortise shellcheck
	$(MAKE) -C blip shellcheck
	shellcheck test-api-discovery.sh
	shellcheck -ax -P . deploy/azure/tests/*-smoke.sh

# The optimized CI profile keeps assertions on. Always run the client against
# a real server: its server-backed tests otherwise skip when TENON_BIN is unset.
test:
	cargo build --profile ci --locked -p tenon --bin tenon
	TENON_BIN="$(CARGO_TARGET_DIR)/ci/tenon" cargo test --workspace --locked --profile ci
	python3 -B -m unittest test_generation
	python3 -B -m unittest discover -s observability
	python3 -B -m unittest discover -s smoke
	TENON_BIN="$(CARGO_TARGET_DIR)/ci/tenon" ./test-api-discovery.sh
	$(MAKE) -C mortise test-tools
	$(MAKE) -C blip test-tools
	$(MAKE) -C deploy/azure test

verify: check test
	$(MAKE) -C tenon smoke TENON_BIN="$(CARGO_TARGET_DIR)/ci/tenon"
	$(MAKE) -C tenon smoke SUITE=tenants TENON_BIN="$(CARGO_TARGET_DIR)/ci/tenon"
