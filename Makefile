.PHONY: help controllers api-docs

help:
	@echo 'controllers  Generate Blip, Mortise and Azure controller manifests'
	@echo 'api-docs     Refresh controller manifests and generate docs/api (Python 3 + PyYAML)'

controllers:
	$(MAKE) -C blip controllers
	$(MAKE) -C mortise controllers
	$(MAKE) -C deploy/azure controllers

api-docs: controllers
	./generate-api-docs.py
