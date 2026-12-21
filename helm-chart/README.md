# Trustee Helm Chart

## Management access and attestation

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
only tokens from its server-side session. The 1.7.4-4 chart automatically
updates stock 1.7.4 image tags for AS, REST AS, KBS and Gateway, including
when using `helm upgrade --reuse-values`. If you mirror the images, copy
the four updated tags first. Custom tags must contain matching builds.

The 1.7.4 chart stores API-written policies in container filesystems.
A plain Helm upgrade recreates these files from defaults. For customized
policies, pause policy updates and verify the live KBS, gRPC AS and REST
AS Rego against a trusted copy before migration. In particular, earlier
REST AS versions exposed policy management without authentication.

For the stock single-replica layout, run the following from a trusted
admin host with access to the source pods and permission to create Secrets.
Use the same kubeconfig and context for both kubectl and Helm.

```bash
tar -xOf trustee-1.7.4-4.tgz trustee/files/upgrade-1.7.4.sh > upgrade-1.7.4.sh
bash upgrade-1.7.4.sh "$RELEASE" "$NAMESPACE" ./trustee-1.7.4-4.tgz
```

The script preserves Helm values, saves three Secrets and passes the
prefix as `policySnapshot`. Set `HELM_POST_RENDERER` if needed.

With `policySnapshot` set, KBS loads `<prefix>-kbs` (`policy.rego`),
gRPC AS loads `<prefix>-as` and REST AS loads `<prefix>-asrestful`
(`*.rego`, including `default.rego`). These Secrets seed writable copies
on every container start. Keep the Secrets current when changing policies
through the API. Restrict access and remove unused snapshots after the
rollback window.

Both KBS and AS reject sample and sample-device evidence by default. Only
isolated tests should enable `allow_sample_attestation` in the AS configuration
and in the KBS `[attestation_service]` section. Never reuse test signers in
production. Audit responses omit session IDs, request bodies and claims,
including on existing rows. Roll out all patched images together, invalidate
old sessions, and review retention of historical audit databases and backups.
