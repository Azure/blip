# Each template ends at `  script: |`. Keep Lua line numbers and blank lines intact.
controller_deploy ?= deploy
controller_manifests := $(patsubst controllers/%.yaml.in,$(controller_deploy)/%.yaml,$(wildcard controllers/*.yaml.in))

.PHONY: controllers $(controller_manifests)
controllers: $(controller_manifests)

# An optional ordered library list lets several controllers share the same
# source while keeping each deployed script self-contained.
.SECONDEXPANSION:
$(controller_manifests): $(controller_deploy)/%.yaml: controllers/%.yaml.in $$(libs_$$*) controllers/%.lua
	@mkdir -p $(@D)
	@{ \
		printf '%s\n' '# THIS FILE IS GENERATED. DO NOT MODIFY. Edit $< and controllers/$*.lua, then run make controllers.' && \
		cat $< && \
		for lib in $(libs_$*); do \
			printf '    do -- %s\n' "$$lib" && sed '/./s/^/    /' "$$lib" && printf '    end\n' || exit 1; \
		done && sed '/./s/^/    /' controllers/$*.lua; \
	} > $@.tmp && mv $@.tmp $@
