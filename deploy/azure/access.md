# Tenant kubectl access

## Direct sign-in

Register **Joinery** once in Microsoft Entra as a public client for accounts
in any organizational directory. Add **Mobile and desktop applications**
with redirect URI `http://localhost` (Entra ignores the loopback port).
Use its application ID as `JOINERY_CLIENT_ID` for all customers. Allow
`openid profile offline_access` and obtain consent where required. No client
secret is needed. Allow the user's egress IP on TCP 6443 and outbound HTTPS
from Tenon to `login.microsoftonline.com` for discovery and signing keys.

As a [platform admin](README.md#get-a-fresh-admin-kubeconfig) with PyYAML,
set `DIRECTORY` to the customer's directory ID and `USER_OID` to the user's
**object ID in that directory** (including for guests). From the repo root:

```sh
tool=deploy/azure/tenon-azure
vault=tenon-stable-example
$tool tenant add acme --vault "$vault" --directory "$DIRECTORY" --client-id "$JOINERY_CLIENT_ID"
$tool tenant grant acme --vault "$vault" --directory "$DIRECTORY" --user "$USER_OID" > acme.kubeconfig
```

Send `acme.kubeconfig` to the user. It contains the serving CA, the URL
`/tenants/<uid>` and an exec login. Users need only kubectl and
[int128/kubelogin](https://github.com/int128/kubelogin) (`kubectl krew install oidc-login`).
The first command opens a browser. No Azure subscription or Key Vault access is required.

```sh
export KUBECONFIG=./acme.kubeconfig
kubectl get tenonnamespaces
kubectl get sandboxes -n default  # if Blip is enabled
```

Enrollment trusts one directory-specific v2 issuer per `add` (up to eight).
Only a grant binds `oidc:entra-<directory>:<oid>` in this tenant. `tenant-user`
reads namespaces and controllers. [Blip customers](../../blip/deploy/fabric.md)
also get [sandbox-user](../../blip/deploy/sandbox-user.yaml) in `default`.
Rerun `grant` to regenerate the config or pick up Blip after `enable`.
Remove this user's managed bindings without changing other grants:

```sh
$tool tenant revoke acme --vault "$vault" --directory "$DIRECTORY" --user "$USER_OID"
```

## Kubernetes aggregation

Pass the target cluster's admin kubeconfig instead of, or together with,
the Entra options. Its API server must reach Tenon on TCP 6443.

```sh
$tool tenant add acme --vault "$vault" --kubeconfig ./cluster.kubeconfig
kubectl --kubeconfig ./cluster.kubeconfig get tenonnamespaces
```

This registers the cluster's front-proxy CA and allowed certificate names,
binds the current `k8s:` user to `tenant-operator`, and publishes Tenon and
Mortise. For an allocated Blip customer it also binds `sandbox-user` and
publishes compute. Rerun after enabling Blip. Both login paths use the same
tenant UID and preserve existing mTLS credentials. Infrastructure and isolated
execution tenants are platform-only.
