.PHONY: help build build-control check test venv guest-assets status bootstrap release workload-controllers
.DEFAULT_GOAL := help
controller_deploy := manifests
libs_rollout := controllers/lib/azure.lua
libs_capacity := controllers/lib/policy.lua controllers/lib/observations.lua controllers/lib/scaling.lua
include ../../controllers.mk

help:
	@echo '  bootstrap  Start the temporary control plane in CONFIG'
	@echo '  status  Show the control plane, pools and operations (set KUBECONFIG)'
	@echo '  release Build, publish and roll out compatible binaries (WAIT defaults to 45m)'
	@echo '  venv    Prepare .local/venv for the CLI and tests (uv or venv + pip, Python 3.11+)'
	@echo '  guest-assets  Build Ubuntu 24.04 guest assets in .local (Docker, Rust, cpio, zstd)'
	@echo '  build   Build the Linux amd64 release binaries'
	@echo '  check   Check that the CLI loads and show its usage'
	@echo '  test    Run local tests (Lua 5.4, Python 3.11+, asn1crypto, cryptography, PyYAML)'

CONFIG ?= ../../.deploy.env
cli := .local/venv/bin/python3 -B tenon-azure
bootstrap: venv controllers
	$(cli) bootstrap --config "$(CONFIG)"

release: WAIT = 45m
release: venv controllers workload-controllers
	$(cli) release --config "$(CONFIG)" --timeout "$(WAIT)" $(if $(DRY_RUN),--dry-run) $(if $(REFRESH_MSHV_KERNEL),--refresh-mshv-kernel)

workload-controllers:
	$(MAKE) -C ../../blip controllers
	$(MAKE) -C ../../mortise controllers

dependencies := asn1crypto==1.5.1 cryptography==46.0.5 PyYAML==6.0.3
venv:
ifneq ($(shell command -v uv),)
	uv venv --allow-existing --python python3 .local/venv
	uv pip install --python .local/venv/bin/python $(dependencies)
else
	python3 -m venv .local/venv
	.local/venv/bin/python3 -m pip install $(dependencies)
endif

# Ubuntu 24.04 amd64 virtual kernel. Cache both packages for offline retries.
kernel := 6.8.0-155-generic
image_sha := eab1d540837a2c00ef51d32292eeaebff4513356c8de77de90889c989b1723fd
modules_sha := 724188657b98fa17f6d7119d19bacdc51128865e01434a7578255f8a92d0fee8
.local/kernel/$(kernel).ready:
	mkdir -p .local/kernel
	docker run --rm -v "$(CURDIR)/.local/kernel:/out" ubuntu:24.04 sh -ec '\
		cd /out; \
		if ! ls linux-image-$(kernel)_*.deb linux-modules-$(kernel)_*.deb >/dev/null 2>&1; then \
			apt-get -qq update; apt-get download linux-image-$(kernel) linux-modules-$(kernel); \
		fi; \
		printf "%s  %s\n" $(image_sha) linux-image-$(kernel)_*.deb | sha256sum -c -; \
		printf "%s  %s\n" $(modules_sha) linux-modules-$(kernel)_*.deb | sha256sum -c -; \
		for pkg in linux-image-$(kernel)_*.deb linux-modules-$(kernel)_*.deb; do dpkg-deb -x "$$pkg" /tmp/root; done; \
		for opt in VIRTIO_BLK VIRTIO_NET VIRTIO_PCI EXT4_FS; do grep -qx "CONFIG_$$opt=y" /tmp/root/boot/config-$(kernel); done; \
		cp /tmp/root/boot/vmlinuz-$(kernel) vmlinuz; chmod 644 vmlinuz; \
		mods=$$(find /tmp/root -type d -path "*/lib/modules/$(kernel)" -print -quit); test -n "$$mods"; \
		mkdir -p modules; cp -r "$$mods/." modules/; \
		sha256sum linux-*-$(kernel)_*.deb vmlinuz modules/modules.builtin modules/kernel/net/vmw_vsock/*.ko* > $(kernel).tmp; mv $(kernel).tmp $(kernel).ready'

HYPERVISOR ?= kvm
ifeq ($(HYPERVISOR),mshv)
hypervisor := .local/cloud-hypervisor-mshv
guest-assets: .local/mshv/kernel.tgz .local/mshv/pdata_tools
else ifeq ($(HYPERVISOR),kvm)
hypervisor := .local/cloud-hypervisor
else
$(error expected HYPERVISOR=kvm or mshv)
endif

.local/mshv/kernel.tgz: build-mshv-kernel.sh
	bash $<

.local/mshv/pdata_tools: build-thin-tools.sh
	bash $<

$(hypervisor): ../../blip/build-mshv.sh
	mkdir -p .local
	../../blip/build-mshv.sh $@ $(HYPERVISOR)

guest-assets: export MODULES := $(CURDIR)/.local/kernel/modules
guest-assets: .local/kernel/$(kernel).ready $(hypervisor)
	cd .local/kernel && sha256sum -c $(kernel).ready
	install -m 0644 "$$(../../blip/shim/build.sh --vsock)" .local/guest.cpio
	sha256sum .local/kernel/vmlinuz $(hypervisor) .local/guest.cpio

# Build each service with its own features. A combined build enables Mortise's
# allocator background threads in Tenon and changes the control-only artifacts.
build-control:
	cd ../.. && cargo build --locked --release -p tenon
	cd ../.. && cargo build --locked --release -p mortise

build: build-control
	cd ../.. && cargo build --locked --release -p blip

status:
	test -f "$(KUBECONFIG)"
ifneq ($(WAIT),)
	kubectl --kubeconfig "$(KUBECONFIG)" wait --timeout="$(WAIT)" --for=jsonpath='{.status.phase}'=Ready componentpools --all
	kubectl --kubeconfig "$(KUBECONFIG)" wait --timeout="$(WAIT)" --for=jsonpath='{.status.phase}'=Ready azurecontrolplane/default
endif
	kubectl --kubeconfig "$(KUBECONFIG)" --request-timeout=30s get azurecontrolplane default -o custom-columns=PHASE:.status.phase,RELEASE:.status.currentRelease,MESSAGE:.status.message
	kubectl --kubeconfig "$(KUBECONFIG)" --request-timeout=30s get componentpools -o custom-columns=POOL:.metadata.name,DESIRED:.spec.replicas,READY:.status.readyReplicas,UPDATED:.status.updatedReplicas,PHASE:.status.phase,MESSAGE:.status.message
	kubectl --kubeconfig "$(KUBECONFIG)" --request-timeout=30s get azurevms,azureoperations -o custom-columns=NAME:.metadata.name,PHASE:.status.phase,MESSAGE:.status.message

check:
	python3 -B tenon-azure --help

test:
	lua5.4 tests/blip-health.lua
	lua5.4 tests/capacity.lua
	lua5.4 tests/rollout.lua
	python3 -B -m unittest discover -s tests
