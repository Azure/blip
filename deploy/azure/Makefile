.PHONY: help build check test
.DEFAULT_GOAL := help
controller_deploy := manifests
include ../../controllers.mk

help:
	@echo '  build   Build the Linux amd64 release binaries for tenon-azure up --skip-build'
	@echo '  check   Check that the CLI loads and show its usage'
	@echo '  test    Run local tests (Lua 5.4, Python 3.11+, asn1crypto, cryptography, PyYAML)'

build:
	$(MAKE) -C ../../tenon release
	$(MAKE) -C ../../mortise release
	$(MAKE) -C ../../blip release

check:
	python3 -B tenon-azure --help

test:
	lua5.4 tests/rollout.lua
	python3 -B -m unittest discover -s tests
