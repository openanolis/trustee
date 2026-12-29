# Trustee Helm Chart

## Management access and attestation

When deploying from source, build and select matching Gateway, KBS, gRPC AS
and REST AS images. Updating templates alone cannot patch older binaries.

The Gateway checks administrator JWTs against the Ed25519 public key in
`kbs.userKeysSecretName` (only `public.pub` is mounted). The console already
signs these tokens. API clients must send an unexpired administrator JWT in
`Authorization: Bearer <jwt>` to read audits, list resources, read or change
policies, or manage RVPS. Outside Helm, set `TRUSTEE_GATEWAY_ADMIN_PUBLIC_KEY`
to the PEM public key path. Missing or invalid keys deny management requests.
Use TLS at the ingress before signing in or sending credentials.

The chart retains the KBS and REST AS intranet LoadBalancers. Restrict
direct access to trusted networks. REST AS also checks administrator JWTs
for all policy operations. Outside Helm, set `TRUSTEE_AS_ADMIN_PUBLIC_KEY`
to the administrator public key path to enable this check.

With the bundled AS, resource clients may use either the RCAR session
cookie or an independent `Authorization: Bearer <attestation-jwt>` request.
The KBS init container creates the `trustee-as-signer` Secret once per
namespace. Both AS deployments sign with its P-256 leaf key. KBS mounts
only the CA certificate and validates the token's signing chain. Restrict
Secret access and back up the signing identity. Rotate it before the
10-year certificate expiry by replacing the Secret and restarting AS and
KBS together. Clients must re-attest after the first upgrade from an
ephemeral signer or a signing identity rotation.

For an external AS (`as_ip`), set `kbs.trustedAsSecretName` to a Secret
containing the AS trust anchor as `ca.crt`. The AS must include the matching
certificate chain in the token JWK. Without configured trust, KBS accepts
only tokens from its server-side session. For shared storage, also supply
`token-signer.crt` alongside the existing key in
`sharedStorage.asKeysExistingSecret` when using this trust anchor. Build
and deploy the matching AS, KBS (including init) and Gateway images together.

The 1.7.4 chart stores API-written policies in container filesystems.
A plain Helm upgrade recreates these files from defaults. For customized
policies, pause policy updates and verify the live KBS, gRPC AS and REST
AS Rego against a trusted copy before migration. In particular, earlier
REST AS versions exposed policy management without authentication.

With `policySnapshot` set, KBS loads `<prefix>-kbs` (`policy.rego`),
gRPC AS loads `<prefix>-as` and REST AS loads `<prefix>-asrestful`
(`*.rego`, including `default.rego`). These Secrets seed writable copies
on every container start. Keep the Secrets current when changing policies
through the API. Restrict access and remove unused snapshots after the
rollback window. Shared storage uses its own policy store.

Both KBS and AS reject sample and sample-device evidence by default. Only
isolated tests should enable `allow_sample_attestation` in the AS configuration
and in the KBS `[attestation_service]` section. Never reuse test signers in
production. Audit responses omit session IDs, request bodies and claims,
including on existing rows. Roll out all patched images together, invalidate
old sessions, and review retention of historical audit databases and backups.


## Multi-replica shared storage

Set `sharedStorage.enabled=true` to move authoritative mutable state from
writable pod volumes to MySQL. The chart reads Rust-service and Gateway
database credentials from an existing Secret, mounts pre-created AS and TPM
PCA keys read-only, and removes KBS/Gateway PVC templates and the RVPS
`emptyDir` state volume.

See [Trustee shared storage and multi-replica deployment](../docs/shared-storage.md)
for required Secret keys, values, backend compatibility and migration steps.

## Aliyun KMS Resource Backend

KBS can use Aliyun KMS generic secrets as the resource backend when the KBS image
is built with the `aliyun` feature.

Set `kbs.aliyunKms.enabled=true` and choose one authentication mode:

- AAP client key: set `clientKey`, `kmsInstanceId`, `password`, and `certPem`.
- AccessKey: set `regionId` and inject `ALIYUN_KMS_ACCESS_KEY_ID` and
  `ALIYUN_KMS_ACCESS_KEY_SECRET` through the pod environment. The recommended
  Helm path is to set `accessKeyExistingSecret` so the credentials come from an
  existing Kubernetes Secret.

For private cloud deployments, also set `endpoint` to the KMS intranet endpoint
provided by the private cloud KMS owner. If the endpoint uses a private CA, set
`certPem` to the CA certificate. `insecureSkipTlsVerify=true` is only intended
for temporary test environments where the certificate chain cannot yet be
trusted.

Example:

```yaml
kbs:
  aliyunKms:
    enabled: true
    regionId: "cn-test"
    endpoint: "kms-intranet.cn-test.example.com"
    certPem: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
    accessKeyExistingSecret: "aliyun-kms-credential"
    accessKeyIdSecretKey: "access_key_id"
    accessKeySecretSecretKey: "access_key_secret"
    insecureSkipTlsVerify: false
```

Create the referenced secret before installing or upgrading the chart:

```shell
kubectl create secret generic aliyun-kms-credential \
  --from-literal=access_key_id='LTAI...' \
  --from-literal=access_key_secret='secret...'
```

The old `kmsIntanceId` value key is still accepted for compatibility, but new
deployments should use `kmsInstanceId`.
