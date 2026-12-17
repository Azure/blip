.PHONY: help controllers api-docs deploy release

help:
	@echo 'deploy       Bootstrap or verify the Azure deployment in .deploy.env'
	@echo 'release      Build, publish and roll out compatible binaries to the .deploy.env target'
	@echo 'controllers  Generate Blip, Mortise and Azure controller manifests'
	@echo 'api-docs     Refresh controller manifests and generate docs/api (Python 3 + PyYAML)'

deploy:
	$(MAKE) -C deploy/azure deploy

release:
	$(MAKE) -C deploy/azure release

controllers:
	$(MAKE) -C blip controllers
	$(MAKE) -C mortise controllers
	$(MAKE) -C deploy/azure controllers

api-docs: controllers
	./generate-api-docs.py
