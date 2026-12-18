include ../rust.mk

.PHONY: shellcheck smoke smoke-help smoke-ci test-ci explore fuzz seeds bench tenant-load

lint: shellcheck

shellcheck: ## Lint the scripts and fault harnesses
	shellcheck scripts/*.sh
	shellcheck -ax -P .. smoke.sh tests/*/run.sh

smoke: ## Run the kubectl suite or select one with SUITE=tenants, SUITE=jepsen, etc.
	./smoke.sh $(SUITE)

smoke-help: ## List integration suites and their prerequisites
	./smoke.sh --help

smoke-ci: export TENON_BIN := $(abspath $(or $(CARGO_TARGET_DIR),../target))/ci/tenon
smoke-ci: ## Run both local smoke suites against the CI test binary
	./smoke.sh
	./smoke.sh tenants

test-ci: ## Run optimized tests and both CI smoke suites with debug assertions
	cargo test --profile ci --locked
	$(MAKE) smoke-ci

MODEL ?= cluster
explore: ## Run a full model check (MODEL=cluster, coord, group, lsm, memloss, register or stream)
	TENON_MC_FULL=1 cargo test --release --locked --lib '::$(MODEL)_explore' -- --include-ignored --test-threads=1

seeds: ## Replay the checked-in fuzz seeds on stable Rust
	cargo test --locked --test fuzz

fuzz: ## Fuzz all formats or set FORMAT=cbor FUZZ_SECONDS=60 (nightly, cargo-fuzz)
	./scripts/fuzz.sh $(FORMAT)

BENCH_ARGS ?= --quick
bench: ## Benchmark API throughput (override BENCH_ARGS, e.g. '--only all')
	./scripts/bench.sh $(BENCH_ARGS)

tenant-load: release ## Benchmark tenant fairness (BENCH_ARGS defaults to --quick)
	python3 scripts/tenant_load.py $(BENCH_ARGS)

GO_SUITES := tests/clientgo tests/ctrlrt tests/diff tests/jepsen
.PHONY: go $(GO_SUITES)
go: $(GO_SUITES) ## Check formatting, vet, test and build all Go 1.27 test drivers

$(GO_SUITES): export GOFLAGS = -mod=readonly
$(GO_SUITES):
	test -z "$$(gofmt -l $@)"
	go -C $@ vet ./...
	go -C $@ test ./...
	go -C $@ build -o ../../target/go/ ./...
