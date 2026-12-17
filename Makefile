.PHONY: help controllers api-docs deploy

help:
	@echo 'deploy       Bootstrap or verify the Azure deployment in .deploy.env'
	@echo 'controllers  Generate Blip, Mortise and Azure controller manifests'
	@echo 'api-docs     Refresh controller manifests and generate docs/api (Python 3 + PyYAML)'

deploy:
	$(MAKE) -C deploy/azure deploy

controllers:
	$(MAKE) -C blip controllers
	$(MAKE) -C mortise controllers
	$(MAKE) -C deploy/azure controllers

api-docs: controllers
	./generate-api-docs.py
