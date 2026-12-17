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
override controller_manifests := deploy/replicas.yaml
include ../controllers.mk

# Keep test controllers out of `kubectl apply -f deploy/`.
controller_deploy := deploy/smoke
smoke_templates := $(filter-out controllers/replicas.yaml.in,$(wildcard controllers/*.yaml.in))
override controller_manifests := $(patsubst controllers/%.yaml.in,deploy/smoke/%.yaml,$(smoke_templates))
include ../controllers.mk
