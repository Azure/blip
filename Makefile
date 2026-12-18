.PHONY: help controllers api-docs bootstrap release
CONFIG ?= .deploy.env

help:
	@echo 'bootstrap    Start a temporary Azure control plane in .deploy.env'
	@echo 'release      Build, publish and roll out compatible binaries to the .deploy.env target'
	@echo 'controllers  Generate Blip, Mortise and Azure controller manifests'
	@echo 'api-docs     Refresh controller manifests and generate docs/api (Python 3 + PyYAML)'

bootstrap release:
	$(MAKE) -C deploy/azure $@ CONFIG="$(if $(filter /%,$(CONFIG)),,$(CURDIR)/)$(CONFIG)"

controllers:
	$(MAKE) -C blip controllers
	$(MAKE) -C mortise controllers
	$(MAKE) -C deploy/azure controllers

api-docs: controllers
	./generate-api-docs.py
