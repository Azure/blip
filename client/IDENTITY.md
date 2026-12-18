# Workload identity

Request a short-lived bearer token from a Blip VirtualMachine:

```rust
let token = tenon_client::identity::token("payments").await?;
```

Send it to the intended service over verified TLS. Renew before `exp` (15 minutes
after issuance). Use `identity::credential` for both the JWT and its expiry.
Blip identifies the workload by its vsock connection (CID 2, port 29797).

Configure verifiers with the expected [Tenon issuer](../tenon/README.md#workload-tokens)
and audience. Discover the JWKS at `/.well-known/openid-configuration`, verify the ES256
signature, issuer, audience and expiry, then authorize the exact `sub`:

- `tenant/<tenant-uid>/virtualmachines/<vm-uid>`
- `platform/virtualmachines/<vm-uid>` for platform VMs

The subject survives a reboot or move. Recreating the tenant or VM gives it a new UID.
The signed `tenon` claim contains `tenantUID` (empty on the platform), `uid` (VM UID),
`namespace`, `name` and `node` at issuance. Stopping or deleting a workload prevents
new issuance; issued tokens remain valid until expiry.

The [isolated Mortise pool](../blip/deploy/fabric.md#mortise-execution-pool)
reserves `mortise-runtime` and `mortise-script`. These produce three-minute
`mr1.` credentials for the assigned Controller only. Mortise renews both
credentials every minute. Each watch keeps the credential it opened with,
so the guest resumes its shard and Keepalive watches from their last delivered
revisions after renewal. Tenon rechecks the assignment during use, including
on open watches. Ordinary VMs cannot request these audiences.

## Kubernetes

On Kubernetes 1.30+, configure kube-apiserver with `--authentication-config` pointing
to a file like this. Use a distinct audience for each cluster. The API server must
reach the issuer and trust its TLS certificate (set `issuer.certificateAuthority`
to the PEM CA bundle for a private CA).

```yaml
apiVersion: apiserver.config.k8s.io/v1beta1
kind: AuthenticationConfiguration
jwt:
- issuer:
    url: https://tenon.example.com
    audiences: [kubernetes.example.com]
  claimValidationRules:
  - expression: 'claims.tenon.tenantUID == "<tenant-uid>"'
  claimMappings:
    username: {claim: sub, prefix: "tenon:"}
```

Bind a Role to the User `tenon:tenant/<tenant-uid>/virtualmachines/<vm-uid>`.
For platform VMs match `""` instead and bind `tenon:platform/virtualmachines/<vm-uid>`.

In `client/`, run `cargo build --release --example token`. Install
`../target/release/examples/token` in the VM. The [example](examples/token.rs)
prints a JWT for `token AUDIENCE` or acts as a kubeconfig plugin:

```yaml
users:
- name: vm
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: /usr/local/bin/token
      args: [kubernetes.example.com]
      interactiveMode: Never
```

`kubectl auth whoami` should show the prefixed subject. The plugin returns an
`ExecCredential` with the token's expiry so client-go can refresh it over vsock.
