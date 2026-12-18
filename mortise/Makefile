include ../rust.mk

.PHONY: shellcheck smoke test-tools

lint: shellcheck
test: test-tools

shellcheck: ## Lint smoke tests and guest image build
	shellcheck -ax -P .. smoke.sh tenant.sh deploy/build.sh

smoke: ## Check shard failover and tenant execution (kubectl, jq, PyYAML; optional TENON_BIN)
	./smoke.sh
	./tenant.sh

test-tools: ## Test Lua controllers and examples (Lua 5.4)
	lua5.4 tests/replicas.lua
	lua5.4 tests/review.lua

controllers: ## Regenerate production and smoke test controller manifests

libs_replicas := controllers/lib/scale.lua
# Keep test controllers out of `kubectl apply -f deploy/`.
controller_path = $(controller_deploy)/$(if $(filter replicas,$(1)),,smoke/)$(1).yaml
include ../controllers.mk
