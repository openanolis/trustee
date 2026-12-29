# Release one KBS resource to a TDX workload

Use a dedicated KBS when several applications share a TDX guest and only
one should decrypt a resource. The `tdx-workload-v1` profile requires a
trusted `cdh-workload-broker` and a workload-aware client. The client generates a
fresh P-256 key pair in the requesting process. KBS encrypts the resource
to that public key. Only the application holds the private key.

## Configure a single replica

1. Build KBS with the built-in Attestation Service (AS), TDX verification
   and RVPS. The following build uses Intel's DCAP quote verification library.

   ```sh
   cargo build --locked -p kbs --bin kbs --no-default-features \
     --features coco-as-builtin-no-verifier,attestation-service/fs,attestation-service/policy-rvps,attestation-service/tdx-verifier
   ```

2. Copy the [sample configuration](../test_data/configs/tdx-workload.toml)
   to `/etc/trustee/workload.toml`.
   Replace the example paths and loopback address. Provide separate keys
   for HTTPS, administrator authentication (Ed25519), and EAR signing
   (P-256). This mode requires HTTPS, a built-in AS and an EAR signer with
   a local certificate chain. Configure only the dedicated EAR CA in
   `trusted_certs_paths`. The chain must validate for client authentication.
   Keep `insecure_http`, `insecure_api` and `insecure_key` disabled. Leave
   `trusted_jwk_sets` and `extra_teekey_paths` empty.

3. Configure the same audience on KBS, the guest broker and the client.
   Install the broker's Ed25519 public key in PEM SubjectPublicKeyInfo
   format on KBS. Keep its private key exclusively with the broker.

   ```toml
   [workload]
   audience = "pay-test"
   broker_public_key = "/etc/trustee/workload/broker-public.pem"
   ```

4. Copy [tdx_workload.rego](../../policy/tdx_workload.rego) to the configured
   `policy_engine.policy_path`. Its empty grant map denies every read.
   Replace `grants := {}` with the approved path, workload ID, guest
   UID and lowercase SHA-256 digest of the requesting executable. The
   sample also requires TDX TCB status code 0 and unexpired collateral.

   ```rego
   grants := {
       "resource/demo/key/a": {
           "id": "pay",
           "uid": 21001,
           "exe_sha256": "<replace with the 64-character approved digest>"
       }
   }
   ```

5. Start `target/debug/kbs --config-file /etc/trustee/workload.toml`.
   Provision the approved reference values and a test resource through the
   authenticated management APIs. The [default AS policy](../../attestation-service/src/token/ear_default_policy_cpu.rego)
   requires boot measurements, the kernel command line, `tdx.xfam`, a
   nonempty `aael.tdx.required_files` list and approved
   `measurement.file.<path>` values for all measured files. Check the active
   policies with `GET /kbs/v0/attestation-policy/default` and
   `GET /kbs/v0/resource-policy`.

## Verify access

Register the **test client's** digest in both the guest broker and KBS.
Run this check under the approved UID. In production, embed the SDK in
the application and approve the application executable.

```sh
cdh-workload-client --url https://kbs.example:8443 --ca /etc/trustee/kbs-ca.pem \
  --audience pay-test --resource demo/key/a
```

The client reports success without printing the resource. Repeat with a
different UID, an unapproved binary and an unlisted path. Each must fail.

| RCAR 0.4.0 step under `/kbs/v0` | Required behavior |
| --- | --- |
| `POST /auth` | Both parties advertise `extra-params.workload-profile = tdx-workload-v1`. KBS issues a nonce and a session cookie. |
| `POST /attest` | KBS verifies the broker signature on the raw quote. AS verifies the TDX binding to the nonce, key and workload. KBS checks the signed EAR against the original request, keeps it server-side and returns HTTP 200 with `{}`. |
| `GET /resource/demo/key/a` | The exact bound path and `data.policy.workload_allow == true` are required. KBS consumes the cookie atomically before reading the resource and returns an `ECDH-ES+A256KW` / `A256GCM` JWE. |

All three steps share a maximum one-minute deadline. Both POST responses set
the same `Secure`, `HttpOnly`, `SameSite=Strict` session cookie. Use only this
cookie after `/auth`. Supplying an `Authorization` or `Attestation` header
on this flow fails. Replaying the successful GET must fail. Start a new
handshake after an interrupted read.

## Wire binding

```mermaid
sequenceDiagram
    participant W as Workload SDK
    participant B as CDH broker
    participant A as Guest AA
    participant K as Dedicated KBS
    participant S as Built-in AS and RVPS
    W->>K: POST auth, tdx-workload-v1
    K-->>W: nonce, profile and session cookie
    W->>B: Unix socket, nonce, public key and resource path
    B->>B: Check sender, pinned process and executable against UID map
    B->>A: Private GetEvidence with SHA-384 digest
    A-->>B: TDX quote, event logs
    B->>B: Check REPORTDATA and recheck the caller
    B-->>W: Runtime claims, signed quote and logs
    W->>K: POST attest in the same session
    K->>S: Validate signed quote against reconstructed runtime data
    S-->>K: Signed EAR
    K-->>W: HTTP 200 and empty JSON object
    W->>K: GET exact resource with same cookie
    K->>K: Check EAR, path and workload_allow, consume session
    K-->>W: JWE addressed to the attested public key
```

The broker accepts only `nonce`, `tee-pubkey` and `resource` over a direct
Unix socket. It supplies the remaining fields. Both ends reconstruct the
same object for the built-in AS. The following values illustrate the shape.

```json
{
  "nonce": "<base64 challenge>",
  "tee-pubkey": {
    "kty": "EC", "crv": "P-256", "alg": "ECDH-ES+A256KW",
    "x": "<base64url x>", "y": "<base64url y>"
  },
  "workload": {
    "profile": "tdx-workload-v1", "audience": "pay-test",
    "resource": "resource/demo/key/a", "id": "pay", "uid": 21001,
    "instance": "4321-87654", "exe_sha256": "<64 lowercase hex digits>"
  },
  "additional-evidence": ""
}
```

TDX REPORTDATA is SHA-384 of the canonical JSON bytes, followed by 16
zero bytes. The broker checks the digest and signs the ASCII profile name,
one zero byte and the raw quote bytes, in that order, with Ed25519.
The wire `runtime-data` contains `nonce`, `tee-pubkey`, `workload` and
`workload-signature` (unpadded base64url). The wire `tee-evidence` carries
`primary_evidence` and the empty `additional_evidence` string. KBS removes
the signature from the digest input and reconstructs `additional-evidence`.
It compares the signed EAR's CPU runtime claims to the complete object above.

## Production limits

- This profile supports CPU-only TDX with one broker key per KBS configuration.
  Trust the guest kernel, launcher, broker and AA. Isolate UIDs, libraries,
  file descriptors, sockets, process memory and the broker key. Executable
  identity alone cannot prevent a compromised authorized process from sharing
  plaintext. A guest administrator remains inside the trust boundary.
- Validate the KBS server certificate on the client. Keep TLS enabled on
  the KBS listener even behind a gateway. Protect sessions from logs and
  untrusted proxies. Use the built-in RVPS or protect any remote RVPS link
  with authenticated encryption.
- The sample uses local files. Protect storage at rest and keep the secret
  repository, policies and credentials separate from ordinary KBS instances.
  Never expose the same secret through a legacy endpoint. The ordinary
  `allow` rule cannot grant a workload read.
- With [shared storage](config.md#shared-storage-configuration), use one
  authoritative store with atomic conditional deletion and TTL across
  replicas. Workload sessions use `kbs_workload_session_v1`. Install and
  read back the policy through the admin API when the shared store is active.
