# A project can override the output path and set an ordered libs_<name> list.
controller_deploy ?= deploy
controller_path ?= $(controller_deploy)/$(1).yaml
controller_names := $(patsubst controllers/%.yaml.in,%,$(wildcard controllers/*.yaml.in))
controller_generator := $(dir $(lastword $(MAKEFILE_LIST)))generate-controllers.py

.PHONY: controllers check-controllers
controllers check-controllers:
	@python3 -B $(controller_generator) $(if $(filter check-controllers,$@),--check) $(controller_deploy) \
		$(foreach name,$(controller_names),--bundle $(call controller_path,$(name)) $(libs_$(name)))

$(foreach name,$(controller_names),$(call controller_path,$(name))): controllers
