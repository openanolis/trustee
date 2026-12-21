%define alinux_release 1
%global config_dir /etc/trustee
%global debug_package %{nil}
%global __brp_mangle_shebangs %{nil}
%bcond_with check

Name:           trustee
Version:        1.11.4
Release:	    %{alinux_release}%{?dist}
Summary:        Daemon services for attestation and secret distribution
Group:          Applications/System
ExclusiveArch:  x86_64 aarch64

License:	Apache-2.0
URL: 		  https://github.com/openanolis/trustee
Source0:  trustee-%{version}.tar.gz
Source1:	vendor.tar.gz
Source2: 	config.toml
Source3:  go-vendor.tar.gz
Source4:  frontend_node_modules.tar.gz
Source5:  challenge-ra-policy.rego

Requires: openssl tzdata sqlite-libs
%ifarch x86_64
Requires: libtdx-verify
BuildRequires: libtdx-attest-devel libtdx-verify-devel
%endif

BuildRequires:  clang perl protobuf-devel git libgudev-devel openssl-devel tpm2-tss tpm2-tss-devel
BuildRequires:  ca-certificates gcc
%if 0%{!?with_go_toolchain:1}
BuildRequires:  golang >= 1.26.10
%endif

# Dual toolchain mode. When `with_rustup` is defined, cargo is provided by rustup
# and these BuildRequires are skipped. When it is not defined, build against the
# system rust toolchain.
%if 0%{!?with_rustup:1}
BuildRequires: cargo >= 1.88.0
BuildRequires: rust >= 1.88.0
%endif

%description
Trustee are daemon services for attestation and secret distribution.

%package -n attestation-challenge-client
Summary:        Challenge-mode remote attestation one-shot CLI

%description -n attestation-challenge-client
A standalone CLI that fetches evidence from attestation-agent and verifies it locally using the attestation-service library, producing an EAR token.

%package -n trustee-frontend
Summary:        Web frontend for trustee services
Requires:       trustee = %{version}-%{release}
Requires:       nginx >= 1.16
BuildRequires:  nodejs >= 20.0.0 npm

%description -n trustee-frontend
Web frontend for trustee attestation and secret distribution services.
This package provides a web-based interface for managing and monitoring 
trustee services including KBS, AS, RVPS, and Gateway.

%prep
%autosetup -n trustee-%{version}
tar -xvf %{SOURCE1}
mkdir -p .cargo
cp %{SOURCE2} .cargo/
tar -xvf %{SOURCE3} -C trustee-gateway
tar -xvf %{SOURCE4} -C frontend

%build
pushd dist/
%ifarch aarch64
make DCAP_BACKEND=rust
%else
make
%endif
popd
pushd frontend/
npm run build
popd

%install
pushd dist/
make install BUILDROOT=%{buildroot} PREFIX=%{_prefix} CONFIG_DIR=%{config_dir}
popd

pushd dist/
make install-frontend BUILDROOT=%{buildroot} PREFIX=%{_prefix} CONFIG_DIR=%{config_dir}
popd

# Install default EAR policy for attestation-challenge-client
install -d %{buildroot}/var/lib/attestation/token/ear/policies/opa
install -m 0644 %{SOURCE5} %{buildroot}/var/lib/attestation/token/ear/policies/opa/default.rego

%if %{with check}
%check
cargo test --release --locked --offline -p verifier --no-default-features --features snp-verifier snp::tests
%endif

%pre
if [ ! -s /etc/trustee/private.key ] && [ -s /etc/trustee/public.pub ]; then
  echo "Cannot install Trustee: private.key is missing while public.pub exists" >&2
  exit 1
fi

%post
private_key=/etc/trustee/private.key
public_key=/etc/trustee/public.pub

if [ -s "$private_key" ] && [ -s "$public_key" ]; then
  : # Preserve the existing pair across upgrades.
elif [ -s "$private_key" ]; then
  # Recover a missing public key from the existing private key without rotating
  # the signing identity.
  umask 077
  public_key_tmp=$(mktemp /etc/trustee/.public.pub.XXXXXX) || {
    exit 1
  }
  if openssl pkey -in "$private_key" -pubout -out "$public_key_tmp"; then
    chmod 0644 "$public_key_tmp"
    chown root:root "$public_key_tmp"
    mv -f "$public_key_tmp" "$public_key"
  else
    rm -f "$public_key_tmp"
    exit 1
  fi
elif [ -s "$public_key" ]; then
  echo "Cannot recover Trustee signing key: private.key is missing" >&2
  exit 1
else
  # First installation: generate both files before publishing either one.
  umask 077
  private_key_tmp=$(mktemp /etc/trustee/.private.key.XXXXXX) || exit 1
  public_key_tmp=$(mktemp /etc/trustee/.public.pub.XXXXXX) || {
    rm -f "$private_key_tmp"
    exit 1
  }
  if ! openssl genpkey -algorithm ed25519 -out "$private_key_tmp" ||
     ! openssl pkey -in "$private_key_tmp" -pubout -out "$public_key_tmp"; then
    rm -f "$private_key_tmp" "$public_key_tmp"
    exit 1
  fi
  chmod 0600 "$private_key_tmp"
  chmod 0644 "$public_key_tmp"
  chown root:root "$private_key_tmp" "$public_key_tmp"
  mv -f "$private_key_tmp" "$private_key"
  mv -f "$public_key_tmp" "$public_key"
fi

chmod 0600 "$private_key"
chmod 0644 "$public_key"
chown root:root "$private_key" "$public_key"

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl start trustee
fi

%post -n trustee-frontend
systemctl enable trustee-frontend
systemctl start trustee-frontend

%preun
if [ "$1" -eq 0 ]; then # uninstall
  if [ -d /run/systemd/system ]; then
    systemctl unmask trustee kbs as as-restful rvps
    systemctl stop trustee kbs as as-restful rvps
    systemctl disable trustee kbs as as-restful rvps
  fi
  rm -f /etc/trustee/private.key /etc/trustee/public.pub
fi

%preun -n trustee-frontend
if [ $1 == 0 ]; then #uninstall
    systemctl stop trustee-frontend
    systemctl disable trustee-frontend
fi

%postun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then # uninstall
  systemctl daemon-reload
  systemctl reset-failed
fi

%postun -n trustee-frontend
if [ $1 == 0 ]; then #uninstall
    rm -f /etc/nginx/conf.d/trustee-frontend.conf
    
    if systemctl is-active --quiet nginx; then
        systemctl reload nginx
    fi
    
    systemctl reset-failed trustee-frontend
fi

%files
%{_prefix}/bin/kbs
%{_prefix}/bin/grpc-as
%{_prefix}/bin/restful-as
%{_prefix}/bin/rvps
%{_prefix}/bin/trustee-gateway
%{_prefix}/bin/rvps-tool
%exclude %{_prefix}/bin/attestation-challenge-client
%config(noreplace) %{config_dir}/kbs-config.toml
%config(noreplace) %{config_dir}/as-config.json
%config(noreplace) %{config_dir}/rvps.json
%config(noreplace) %{config_dir}/gateway.yml
%{_prefix}/lib/systemd/system/kbs.service
%{_prefix}/lib/systemd/system/as.service
%{_prefix}/lib/systemd/system/as-restful.service
%{_prefix}/lib/systemd/system/rvps.service
%{_prefix}/lib/systemd/system/trustee-gateway.service
%{_prefix}/lib/systemd/system/trustee.service

%files -n trustee-frontend
/usr/share/nginx/html/trustee/*
/etc/nginx/conf.d/trustee-frontend.conf
%{_prefix}/lib/systemd/system/trustee-frontend.service
%{_prefix}/bin/trustee-frontend-start

%files -n attestation-challenge-client
%{_prefix}/bin/attestation-challenge-client
/var/lib/attestation/token/ear/policies/opa/default.rego

%changelog
* Mon Dec 21 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.11.4-1
- Verifier: bind TPM and Hygon TPM boot measurements to quoted PCRs and
  extract TDX and CSV v2 boot components from replayed event logs
- Policy: check TPM boot images and command line in the same bank and
  support enrolled TPM boot layouts with additional measured events
- Registrar: allow explicit HTTP compatibility for isolated TPM tests
  while requiring authenticated registration by default

* Fri Dec 18 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.11.3-1
- Verifier: accept TPM and Hygon TPM AA event logs bound to PCR16 or PCR17
  and require an inactive signed PCR17 for PCR16 logs
- Verifier: use verified dcap-qvl 0.7.1 claims in the pure Rust TDX backend,
  reject TD profiling and preserve retryable PCCS errors

* Fri Dec 18 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.11.2-1
- Verifier: report the SHA-256 fingerprint of the verified Hygon CSV chip
  endorsement certificate body
- Policy: require enrolled CSV guest profiles in the built-in, Helm and
  challenge client policies; check guest identity, key digest and policy
- CI: check shipped EAR policies for rules that can bypass appraisal

* Thu Dec 17 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.11.1-1
- Verifier: expose SGX DCAP TCB status and collateral expiry in evidence claims
- Policy: appraise initialized, non-debug SGX enclaves against RVPS MRENCLAVE
  values in the built-in, Helm and challenge client policies
- KBS: allow individual secret reads for appraised SGX enclaves with a bound
  TEE public key and no file-system claim under the default resource policy

* Tue Dec 15 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.11.0-1
- Verifier: verify TDX-bound NVIDIA GPU evidence with local RIM or opt-in NRAS
- Policy: authenticate AAEL measurements, bind TPM appraisal to registered
  hardware and require affirmative trust claims for default KBS access
- Policy: add separate PAI model appraisal and resource authorization policies
- KBS: disable RSA1_5 responses and require RSA-OAEP-256 for resource envelopes
- Storage: release MySQL migration locks on the session that acquired them
- Shelter: add Trustee deployment recipes for cloud and local TDX VMs

* Thu Nov 12 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.10.2-1
- Storage: share KBS, AS, RVPS and Gateway state across replicas with
  transactional MySQL storage and fail-closed configuration validation
- Verifier: support attest-supplied DCAP collateral and current CoCo SNP
  evidence with portable RustCrypto verification
- RPM: support native aarch64 builds using the Rust DCAP backend
- Security: refresh Rust, Go and frontend dependencies and require the
  patched Go toolchain while preserving PKCS11 and MySQL compatibility
- Gateway: cover service APIs with real-service end-to-end tests

* Mon Oct 12 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.10.1-1
- Verifier/Hygon DCU: publish mixed-adapter attestation support using public
  openanolis/csv-rs and normalize chip IDs for local certificate lookup
- RPM: preserve configuration and signing keys across upgrades and support
  package lifecycle operations without systemd
- Rekor: migrate v2 uploads and verification from DSSE to hashedrekord
- RVPS: reduce reference-value query log noise
- CI: refresh Actions runtimes and fix release workflow shellcheck findings

* Mon Sep 21 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.10.1-beta
- Verifier/Hygon DCU: update csv-rs to Hygon's latest secure-adapter revision
  and normalize fixed-width chip IDs for local certificate lookup
- RPM: preserve existing Trustee configuration and signing keys across upgrades,
  safely recover a missing public key, reject an unrecoverable public-only state,
  and support package lifecycle operations without systemd

* Thu Sep 17 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.10.1-alpha
- Verifier/Hygon DCU: use the hardware-validated csv-rs revision for mixed
  PROTO/SECURE adapters and the current driver ioctl ABI
- Build: explicitly retain the existing verifier set while enabling the Hygon
  DCU verifier in both RESTful and gRPC attestation-service binaries

* Mon Sep 14 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.10.0-1
- AS policy: add an opt-in RegoVM backend with async host functions and
  concurrency-safe compiled-program caching
- AS policy: support AS-level artifact-server queries and validate extension
  names before interpolating Rego source
- AS token: accept signer key files containing additional PEM sections
- Verifier/TDX: update dcap-qvl to handle reserved quote attribute bits
- Build: raise the Rust baseline to 1.88, update Regorus to 0.11, and refresh
  the RVDS container base image

* Thu Aug 20 2026 Jiale Zhang <zhangjiale@linux.alibaba.com> - 1.9.0-1
- KBS/Gateway: complete EncryptedDb compatibility and resource key lifecycle APIs
- Verifier/TDX: add age-based collateral cache health and improve PCCS resilience
- Verifier/SNP: verify SVSM vTPM evidence, enforce composite bindings, and support
  Turin v2 reports with offline VCEKs and a default appraisal policy
- Verifier/Keylime: canonicalize agent UUIDs before registrar verification
- AS: add stable evidence errors, configurable HTTP keep-alive, and remove the
  synthetic request ID from attestation results
- AS/RVPS: support on-demand reference queries, in-memory policy/RVPS engines,
  filesystem-free evaluation, and wasm32-compatible core libraries
- AS token/challenge: introduce generic signers and JWT challengers, reload
  challenge keys per request, and publish JWKS only for configured signers
- CI: add wasm32 compile checks, parallelize container builds, and update the
  SLSA manifest tooling

* Tue Jul 21 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.7-3
- Gateway: expose the resource public-key, key reload, rewrap, and rotation
  APIs required by EncryptedDb and EncryptedLocalFs deployments
- Gateway: add end-to-end route coverage for the complete KBS resource API

* Tue Jul 21 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.7-2
- KBS: keep EncryptedDb resource keys within the legacy InnoDB 767-byte
  index limit while preserving their full 255-character capacity
- KBS: initialize EncryptedDb on the existing Actix/Tokio runtime to prevent
  a nested-runtime panic during service startup
- Verifier/TDX: split quote verification into pluggable backends and add an
  opt-in pure-Rust dcap-qvl backend (tdx-dcap-rust) that needs no libsgx DCAP
  shared library; the default build keeps the FFI backend
- Verifier/TDX: resolve the PCCS URL from the DCAP QCNL config and make expired
  collateral non-fatal in the pure-Rust backend
- Verifier/SNP: support attestation report v3-v5, Genoa/Turin platforms and
  on-demand VCEK retrieval from the AMD KDS
- Verifier/TPM: share a pooled registrar client and cache bindings
- AS: enable CORS support in restful-as for browser scenarios
- Gateway: handle CORS and preflight OPTIONS requests, and drop upstream CORS
  headers when proxying
- KBS: zeroize JWE key material to prevent recovery from memory
- KBS: print the config guide when the config fails to parse

* Mon Jun 08 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.6-2
- RPM: depend on libtdx-verify(-devel) from the distro repository instead of
  shipping libsgx-dcap-quote-verify / libsgx-headers .so and headers inside
  the trustee package. The Alinux3 alinux3-plus repo and Anolis 23 EPAO repo
  both publish libtdx-verify now, so the self-contained intel-deps tree and
  the bundled libsgx-* .al8 RPMs under rpm/deps/ are no longer needed.

* Tue Jun 02 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.6-1
- KBS: add EncryptedDb resource backend for multi-replica deployments
  (shared MySQL/SQLite-backed wrap-key store + envelope storage,
  AES-256-GCM at-rest under an Argon2id-derived master key, atomic
  rotation, deferred key purge with configurable grace period)

* Mon Jun 01 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.5-1
- KBS: allow resource plugin configuration override via environment variables
- KBS: self-manage EncryptedLocalFs keys with one-shot rotation API
- KBS: support key rotation for EncryptedLocalFs backend
- KBS/SDK: add reencrypt_resource.py for out-of-band key rotation
- Verifier: fix Hygon TPM SM2 quote signature verification
- Gateway: use 191-char prefix index on aa_instance_heartbeats.instance_id
- Docs: document EncryptedLocalFs key rotation and managed-key rotation

* Mon May 18 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.4-1
- KBS: support private cloud Aliyun KMS endpoints
- AS: add signer transparency support
- Verifier: add Hygon TPM verifier with sm2/sm3 keylime support
- Verifier/TDX: expose TCB verification result and supplemental data in claims
- Verifier: make eventlog a required dependency
- RVPS: export types for external use, add release manifest Rekor support
- Gateway: prefer instance info IP in audit records
- Gateway: fix AA instance heartbeat deduplication
- Rekor v2: unify provenance metadata schema and add OCI-based RVPS verification path
- Release: keep SLSA provenance in release workflow

* Thu Mar 26 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.3-1
- fix(slsa): generate and upload DSSE envelope for Rekor intoto
- chore(slsa): upgrade cosign/rekor-cli and align generator with v3 APIs
- migrate JWK cert-chain verification from OpenSSL to webpki
- docs: add rekor transparency log documents
- refactor(ci): migrate Rekor upload to GuanFu reusable workflow
- feat(attestation-challenge-client): add challenge-based resource injection workflow
- feat(tools/slsa): add UKI artifact type and parse_uki_digest helper by @jialez0
- feat: add set-reference-value-list CLI and optional rv_name for RVPS by @jialez0S

* Thu Feb 26 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.2-1
- Impl rv-release-tool script for eas artifacts
- feat(rvps/gateway): add set_reference_value_list API

* Tue Feb 3 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.1-1
- KBS: add external KMS resource backend with dynamic .so provider loading
- KBS: enable encrypted local fs backend by default in build options
- Docs: update resource backend configuration for ExternalKms

* Mon Jan 26 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.8.0-1
- Add OIDC token support for attestation-service by @jinzihao
- trustee-gateway: add eas_pod_name to audit structure by @jialez0

* Wed Jan 21 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.7.8-1
- Gateway: add credential config and /api/credential endpoint
- KBS: Aliyun KMS backend supports AK env fallback
- Attestation: update EAR policy and AAEL parsing for new measurements

* Wed Jan 7 2026 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.7.7-1
- Release v1.7.6 images and helm-chart by @jialez0 
- Fix repeat kbs-session-id header nits of gateway by @jialez0 
- Gateway: support mysql by @wdsun1008 

* Mon Dec 29 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.7.6-1
- Support skip GPU evidence verification via ENV by @jialez0 in #107
- KBS /resource API: support parse attest token from Attestation header by @jialez0 in #108
- Add RPM release workflow and update Makefile by @1570005763 in #105
- Feat: iml Reference-Value-Distribution-Service (RVDS) by @jialez0 in #109
- RVDS: support ledger eventlog record and ethereumAdapter by @jialez0 in #110
- KBS: support encrypted local fs storage backend by @wdsun1008 in #113
- Challenge RA: impl attestation-oneshot-client by @jialez0 in #114
- Sample verify: support verify ccel and measurement register by @jialez0 in #115
- Add manual trigger support for RPM build workflow with tag name input by @1570005763 in #116
- Challenge RA client: support retrieve reference-value from Rekor by @jialez0 in #118
- slsa provenance: use absolute path as file measurement name by @jialez0 in #119
- Update c-ra client and rvps slsa logic by @jialez0 in #121
- EAR policy: add AI model measurement parse by @jialez0 in #122
- EAR policy: fix tpm measurement algorithm strings by @jialez0 in #123

* Mon Dec 1 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.7.4-1
- Resource Policy: Fix file_system to file-system by @jialez0 in #103

* Tue Nov 4 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.7.3-1
- 
- TPM verifier: Fix parse TPM2B_PUBLIC AK from registrar by @jialez0 in #101
- Release v1.7.0 Image by @jialez0 in #98
- TPM verifier: support keylime registrar for AK endorsement by @jialez0 in #99
- Docs: add reference value computing document by @jialez0 in #100

* Mon Oct 27 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.7.0-1
- AS: support JWT Nonce challenge response by @jialez0 in #91
- Dist: Use EAR token as default token type by @jialez0 in #92
- Fix EAR truste vector parse logic bugs by @jialez0 in #93
- TPM verifier: fix event digests algorithm name by @jialez0 in #94
- Fix event digests algo name and update kbs resource policy by @jialez0 in #95
- Fix AS cargo test failed of ear policy by @jialez0 in #96
- Update documents: add attestation and resource docs by @jialez0 in #97

* Tue Oct 14 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.6.2-1
- add csv policy by @Xynnn007 in #72
- Update helm chart version to 1.6.0 by @jialez0 in #73
- trustee: support proxy by @jiazhang0 in #74
- gateway /audit support return total record count by @jialez0 in #81
- AS: fix csv policy for cryptpilot by @Xynnn007 in #79
- Dockerfile.trustee-gateway: use aliyun mirror to download golang by @jiazhang0 in #78
- Bump actions/checkout from 4 to 5 by @dependabot[bot] in #67
- Ic fix tdx aael by @Xynnn007 in #82
- AS: update TDX ear policy for UEFI eventlog by @Xynnn007 in #83
- AS: fix ear policy for tdx by @Xynnn007 in #85
- Anolis/fix policy with - names by @Xynnn007 in #86
- Optimize HTTP error return details by @jialez0 in #84
- Bug fix: fix ear policy syntax nits by @jialez0 in #87

* Fri Sep 12 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.6.0-2
- Support frontend offline build

* Wed Aug 27 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.6.0-1
- Release v1.5.2 images by @jialez0 in #70
- Protocol rebase to 0.4.0 (support combined attestation) by @jialez0 in #64
- Release v1.6.0 container images by @jialez0 in #71

* Wed Aug 27 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.5.2-1
- doc: update api doc for audit by @wdsun1008 in #61
- Fix kbs-types dependency rev by @jialez0 in #66
- Fix gateway config file path in docker-compose.yml by @jialez0 in #68
- Gateway: support /api/as as /api/attestation-service by @jialez0 in #69

* Tue Jul 29 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.5.1-1
- README: fix components explain by @jialez0 in #58
- Release v1.5.0 images by @jialez0 in #57
- Add Unit tests by @jialez0 in #59
- Gateway: support memory sqlite by @wdsun1008 in #60

* Tue Jul 29 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.5.0-1
- TPM verifier bug fix by @jialez0 in #50
- Dockerfile.frontend: modify nginx config path to consist with RPM by @jialez0 in #51
- Support DELETE method of policy and resources by @jialez0 in #53
- Gateway: add record total number by @wdsun1008 in #54
- Update README.md by @jialez0 in #55
- Update Gateway API Document: Add catalogue by @jialez0 in #56

* Sun Jun 29 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.4.3-1
- TDX verifier: support GPU attestation by @jialez0 in #47
- Frontend: parse json string in claims by @wdsun1008 in #48
- Add trustee Dockerfile by @jialez0 in #49

* Mon Jun 23 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.4.2-1
- Frontend: use noble instead of web crypto by @wdsun1008 in #46

* Mon Jun 16 2025 Weidong Sun <sunweidong.swd@alibaba-inc.com> -1.4.1-1
- Dist: add frontend RPM files by @wdsun1008 in #43
- AS: remove se-verifier to fix Segment Fault in TDX quote verifying by @jialez0 in #44
- TDX Verifier: Support parse CCEL measurements with new format by @jialez0 in #45

* Wed Jun 11 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.4.0-1
- Update RPM makefile and TPM verifier by @jialez0 in #38
- TDX verifier: support parse AA Eventlog by @jialez0 in #39
- Gateway: support AA Instanceinfo by @wdsun1008 in #40
- KBS: Optimize response error HTTP code by @jialez0 in #42

* Sat May 31 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.3.0-1
- Gateway: add claims to attestation audit by @wdsun1008
- Update RPM dist: add policy dir config and intel files by @jialez0
- RPM dist: add Makefile for install by @jialez0
- Gateway: support as restful attestation audit by @wdsun1008
- Fix list resource & health check by @wdsun1008
- RPM dist: fix as-config.json policy dir field name by @jialez0
- Gateway: audit auto cleanup and support https by @wdsun1008

* Wed May 21 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.2.1-1
- Gateway: fix database directory

* Sun May 18 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.2.0-1
- Add trustee gateway service

* Sat May 10 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.1.3-1
- Move bins from /usr/local to /usr

* Thu Apr 3 2025 Jiale Zhang <xinjian.zjl@alibaba-inc.com> -1.1.2-1
- First release
