include ../../rust.mk

.PHONY: shellcheck initramfs

lint: shellcheck

shellcheck: ## Lint the initramfs build script
	shellcheck -ax build.sh

initramfs: ## Package the release shim as target/shim.cpio (requires cpio)
	./build.sh
