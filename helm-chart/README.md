# Trustee Helm Chart

## Management access and attestation

When deploying from source, build and select matching Gateway, KBS, gRPC AS\nand REST AS images. Updating templates alone cannot patch older binaries.\n\nThe Gateway checks administrator JWTs against the Ed25519 public key in
`kbs.userKeysSecretName` (only `public.pub` is mounted). The console already
signs these tokens. API clients must send an unexpired administrator JWT in
`Authorization: Bearer <jwt>` to read audits, list resources, read or change
policies, or manage RVPS. Outside Helm, set `TRUSTEE_GATEWAY_ADMIN_PUBLIC_KEY`
to the PEM public key path. Missing or invalid keys deny management requests.
Use TLS at the ingress before signing in or sending credentials.

The RCAR handshake, attestation and resource retrieval retain their own
protocol checks. With `insecure_key = true`, KBS accepts only tokens obtained
from its server-side session. Keep the session cookie between requests.
For detached tokens, set `insecure_key = false` and configure trusted AS
certificates or JWK sets in KBS. The AS signing key must match that trust
configuration. KBS and REST AS now default to ClusterIP. Migrate callers
using direct load balancers before upgrading and restrict backend access
to trusted workloads.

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
