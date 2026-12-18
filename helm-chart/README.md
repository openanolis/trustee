# Trustee Helm Chart

## Management access and attestation

The Gateway checks administrator JWTs against the Ed25519 public key in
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
