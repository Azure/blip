include ../rust.mk
libs_fabric := controllers/lib/inventory.lua
libs_stripes := controllers/lib/stripes.lua
libs_fabric-stripes := $(libs_fabric) $(libs_stripes)
libs_naming := controllers/lib/naming.lua
libs_vm-pools := $(libs_naming)
libs_snapshot-gc := $(libs_fabric) $(libs_naming) controllers/lib/lineage.lua
libs_agent := controllers/lib/seal.lua controllers/lib/retire.lua
libs_scheduler := $(libs_fabric) $(libs_naming) controllers/lib/capacity.lua $(libs_agent) controllers/lib/handoff.lua
libs_agent-control := $(libs_fabric) $(libs_agent) controllers/transcripts.lua controllers/lib/agent-watch.lua
include ../controllers.mk

.PHONY: shellcheck test-tools smoke smoke-help placement scale shim mshv

controllers: ## Regenerate the Mortise controller manifests in deploy/

lint: shellcheck

shellcheck: ## Lint the host, fabric and network scripts
	shellcheck -ax -P .. smoke.sh tests/handoff.sh tests/fabric.sh tests/fabric-access.sh tests/mesh.sh tests/agent-control.sh tests/latency.sh
	shellcheck -ax deploy/storage/*.sh deploy/agent/build.sh shim/build.sh

test-tools: ## Test the Lua controllers
	lua5.4 tests/host-status.lua
	lua5.4 tests/vm-pools.lua
	lua5.4 tests/host-eligibility.lua
	lua5.4 tests/stripes.lua
	lua5.4 tests/inventory.lua
	lua5.4 tests/capacity.lua
	lua5.4 tests/scheduler.lua
	lua5.4 tests/agent-control.lua
	python3 -B -m unittest test_fabric_storage
	lua5.4 tests/snapshot-gc.lua

smoke: ## Run host reconciliation or set SUITE=fabric-access, handoff, mesh (sudo), etc.
	./smoke.sh $(SUITE)

smoke-help: ## List smoke suites, including privileged and VM tests
	./smoke.sh --help

placement: ## Run placement fault simulations (PLACEMENT_COUNT defaults to 30000)
	PLACEMENT_COUNT=$${PLACEMENT_COUNT:-30000} cargo test --locked --release --test placement faults -- --nocapture

scale: ## Place 4M Sandboxes on 100k hosts, then replay one of 64 scheduler shards
	cargo test --locked --release --test placement -- --ignored --exact scale --nocapture
	lua5.4 tests/capacity.lua --bench

shim: ## Build the guest initramfs (requires cpio)
	./shim/build.sh

mshv: ## Build the MSHV-only Cloud Hypervisor in target/
	mkdir -p target
	./build-mshv.sh target/cloud-hypervisor-mshv
