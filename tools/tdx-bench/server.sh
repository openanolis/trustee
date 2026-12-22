#!/usr/bin/env bash
# Isolated test verifier only. No gateway, no external exposure, disposable keys.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
bind=${1:?private IPv4 address}
pccs=${2:?PCCS SGX v4 API base URL}
root="$PWD/fixture"
[[ "$root" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo "Use a simple absolute path" >&2; exit 2; }
[[ "$pccs" =~ ^https://[A-Za-z0-9.:-]+/sgx/certification/v4/$ ]] || exit 2
python3 - "$bind" <<'PY'
import ipaddress, sys
ip = ipaddress.IPv4Address(sys.argv[1])
if not any(ip in ipaddress.ip_network(net) for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
    raise SystemExit("Expected an isolated private IPv4 address")
PY
mkdir "$root"
mkdir -p "$root/keys" "$root/repository/default/keys"
printf '%s' '0123456789ABCDEF0123456789ABCDEF' > "$root/repository/default/keys/perf-32"
(
    cd "$root/keys"
    openssl ecparam -name prime256v1 -genkey -noout -out ca-key.pem
    openssl req -new -x509 -sha256 -days 3 -key ca-key.pem -subj '/CN=Trustee benchmark CA' \
        -config <(printf '[req]\ndistinguished_name = dn\n[dn]\n') -out ca.pem \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
    openssl ecparam -name prime256v1 -genkey -noout -out ear-key.pem
    openssl req -new -sha256 -key ear-key.pem -subj '/CN=Trustee benchmark EAR signer' -out ear.csr
    openssl x509 -req -sha256 -days 3 -in ear.csr -CA ca.pem -CAkey ca-key.pem -CAcreateserial \
        -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n') \
        -out ear-cert.pem
    openssl verify -purpose sslclient -CAfile ca.pem ear-cert.pem
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out nonce.pem 2>/dev/null
    openssl genpkey -algorithm ED25519 | openssl pkey -pubout -out admin.pub
)

cat > "$root/qcnl.conf" <<EOF
PCCS_URL=$pccs
USE_SECURE_CERT=TRUE
RETRY_TIMES=1
RETRY_DELAY=1
PCK_CACHE_EXPIRE_HOURS=168
VERIFY_COLLATERAL_CACHE_EXPIRE_HOURS=168
EOF

# Start a private test stack in this terminal. Stop only its own children on exit.
pids=()
trap 'for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done' EXIT
trap 'exit 130' INT TERM
start() {
    local unit=$1
    shift
    mkdir -p "$root/$unit/cache"
    RUST_LOG=error QCNL_CONF_PATH="$root/qcnl.conf" PCCS_URL="$pccs" \
        XDG_CACHE_HOME="$root/$unit/cache" AZDCAP_CACHE="$root/$unit/cache" \
        "$@" > "$root/$unit/log" 2>&1 &
    pids+=("$!")
    printf '%s=%s\n' "$unit" "$!" >> "$root/pids"
}

for backend in ffi rust; do
    suffix='' rest=8082 builtin=8080 split=8081 grpc=50004
    if [[ $backend == rust ]]; then
        suffix=-rust rest=8083 builtin=8180 split=8181 grpc=51004
    fi
    for mode in restful grpc builtin; do
        d="$root/$mode$suffix"
        mkdir -p "$d"/{as,rvps,policies}
        cat > "$d/as.json" <<EOF
{
  "work_dir": "$d/as",
  "challenge_key_path": "$root/keys/nonce.pem",
  "rvps_config": {
    "type": "BuiltIn",
    "storage": {"type": "LocalFs", "file_path": "$d/rvps"}
  },
  "attestation_token_broker": {
    "type": "Ear",
    "duration_min": 5,
    "policy_dir": "$d/policies",
    "signer": {"key_path": "$root/keys/ear-key.pem", "cert_path": "$root/keys/ear-cert.pem"}
  }
}
EOF
    done
    start "restful$suffix" "bin/$backend/restful-as" --socket "$bind:$rest" --config-file "$root/restful$suffix/as.json"
    start "grpc$suffix" "bin/$backend/grpc-as" --socket "127.0.0.1:$grpc" --config-file "$root/grpc$suffix/as.json"
    for mode in builtin grpc-kbs; do
        d="$root/$mode$suffix"
        port=$builtin
        if [[ $mode == grpc-kbs ]]; then port=$split; fi
        mkdir -p "$d"
        cat > "$d/kbs.toml" <<EOF
[http_server]
insecure_http = true
sockets = ["$bind:$port"]

[attestation_token]
trusted_certs_paths = ["$root/keys/ca.pem"]

[admin]
auth_public_key = "$root/keys/admin.pub"

[policy_engine]
policy_path = "$PWD/resource-policy.rego"

[[plugins]]
name = "resource"
type = "LocalFs"
dir_path = "$root/repository"

[attestation_service]
EOF
        if [[ $mode == grpc-kbs ]]; then
            cat >> "$d/kbs.toml" <<EOF
type = "coco_as_grpc"
as_addr = "http://127.0.0.1:$grpc"
pool_size = 100
EOF
        else
            cat >> "$d/kbs.toml" <<EOF
type = "coco_as_builtin"
work_dir = "$d/as"
challenge_key_path = "$root/keys/nonce.pem"

[attestation_service.rvps_config]
type = "BuiltIn"

[attestation_service.rvps_config.storage]
type = "LocalFs"
file_path = "$d/rvps"

[attestation_service.attestation_token_broker]
type = "Ear"
duration_min = 5
policy_dir = "$d/policies"

[attestation_service.attestation_token_broker.signer]
key_path = "$root/keys/ear-key.pem"
cert_path = "$root/keys/ear-cert.pem"
EOF
        fi
        start "$mode$suffix" "bin/$backend/kbs" --config-file "$d/kbs.toml"
    done
done
echo "Eight processes started. Check fixture/*/log and run the smoke suite before measuring."
wait -n
