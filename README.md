<!-- Copyright (c) Microsoft Corporation.
Licensed under the MIT License. -->

# Blip

> [!NOTE]
> Blip is in active development. The product and this documentation are not yet ready for serious use.

Blip provides a Kubernetes-native platform for running workloads in isolated virtual machines with durable, persistent workspaces. Run any command with fast startup, then resume it later or from another machine.

For [Azure deployment](deploy/azure/README.md#deploy-from-the-repo-root), configure `.deploy.env`, run `make bootstrap` once, then `make release` for the first and subsequent releases.

## From a Sandbox to a VM

The [getting started guide](docs/getting-started.md) and [API reference](docs/api/README.md)
use the name **Joinery** for the platform. Follow a single `Sandbox` through the code:

1. `kubectl` submits the resource to [Tenon](tenon/README.md), which stores it in
   the customer's tenant. Controllers use the [Rust client](client/README.md)
   to watch changes and commit conditional updates.
2. [Mortise](mortise/README.md) runs the Lua [scheduler](blip/controllers/scheduler.lua).
   It records a placement in the customer tenant, then creates an attempt and a VM
   claim together in the host tenant. These records let it resume across cells.
3. The [pool controller](blip/controllers/vm-pools.lua) binds a parked VM to the
   claim, adding the root disk last. The [Blip host](blip/README.md) configures
   storage and networking and reports the running VM.
4. Deleting the Sandbox starts [shutdown and release](blip/SCHEDULING.md#sandbox-lifecycle-and-recovery).
   Disks with `save` names become Snapshots that another Sandbox can clone.

## Development

On Linux, install Rust (1.89 or newer, with rustfmt and Clippy), a C/C++
toolchain, Make, OpenSSL, curl, jq, kubectl, ShellCheck, Lua 5.4 and Python
3.11+. Run `make -C deploy/azure venv` and activate the local test dependencies
with `source deploy/azure/.local/venv/bin/activate`.

- `make build` builds the Rust workspace in `target/`. The static guest shim
  and Tenon fuzz harness have their own builds.
- `make check` checks formatting, lint and generated files. Edit controller
  sources in `controllers/` under each component, then run `make api-docs`
  to regenerate the bundles and API reference.
- `make test` runs the workspace tests, including client tests against a local
  Tenon server, and the Lua and Python suites. `make verify` adds the checks
  and both local Tenon smoke suites. These commands need no Azure settings.

For performance and fault testing see [Tenon](tenon/README.md#integration-tests),
[scheduler scale](blip/SCHEDULING.md) and `make -C blip smoke-help`.

## Contributing

This project welcomes contributions and suggestions.  Most contributions require you to agree to a
Contributor License Agreement (CLA) declaring that you have the right to, and actually do, grant us
the rights to use your contribution. For details, visit [Contributor License Agreements](https://cla.opensource.microsoft.com).

When you submit a pull request, a CLA bot will automatically determine whether you need to provide
a CLA and decorate the PR appropriately (e.g., status check, comment). Simply follow the instructions
provided by the bot. You will only need to do this once across all repos using our CLA.

This project has adopted the [Microsoft Open Source Code of Conduct](https://opensource.microsoft.com/codeofconduct/).
For more information see the [Code of Conduct FAQ](https://opensource.microsoft.com/codeofconduct/faq/) or
contact [opencode@microsoft.com](mailto:opencode@microsoft.com) with any additional questions or comments.

## Trademarks

This project may contain trademarks or logos for projects, products, or services. Authorized use of Microsoft
trademarks or logos is subject to and must follow
[Microsoft's Trademark & Brand Guidelines](https://www.microsoft.com/legal/intellectualproperty/trademarks/usage/general).
Use of Microsoft trademarks or logos in modified versions of this project must not cause confusion or imply Microsoft sponsorship.
Any use of third-party trademarks or logos are subject to those third-party's policies.
