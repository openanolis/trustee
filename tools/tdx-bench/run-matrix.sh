#!/usr/bin/env bash
# Run on one dedicated TDX load generator against a private test deployment.
set -euo pipefail
umask 077
export GODEBUG=asyncpreemptoff=1
host=${1:?private server address}
case "$host" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
    *) echo "Expected a private IPv4 address" >&2; exit 1 ;;
esac
[[ $host =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
declare -A ports=([ffi-rest]=8082 [rust-rest]=8083 [ffi-builtin]=8080 [rust-builtin]=8180
                  [ffi-grpc]=8081 [rust-grpc]=8181)

point() {
    local scenario=$1 group=$2 c=$3 r=$4
    local base="results/$suite/$scenario-$group-c$c-r$r"
    local args=(--duration 6s --warmup 2s)
    case "$scenario" in
        as-verify-challenge|kbs-verify|kbs-verify-get)
            local count=$((1024 / c))
            if (( c == 1 )); then count=256; fi
            args=(--count "$count" --warmup 0 --prep-concurrency 12) ;;
    esac
    if [[ $suite == smoke ]]; then args=(--count 4 --warmup 0); fi
    case "$scenario" in
        kbs-verify-get|kbs-session|kbs-bearer) args+=(--defer-decrypt) ;;
    esac
    ./trustee-tdx-perf --scenario "$scenario" --url "http://$host:${ports[$group]}" \
        --group "$group" --concurrency "$c" --repeat "$r" --timeout 10s \
        --out "$base.json" --raw "$base.csv.gz" "${args[@]}" 2>"$base.stderr" || {
        echo "Failed to prepare $base" >&2
        return 1
    }
    python3 - "$base.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
print('{} {} c{} r{} ok={} err={} {:.2f}/s'.format(
    m['group'], m['scenario'], m['concurrency'], m['repeat'], m['ok'],
    m['failed'], m['throughput_ops_s']))
if not (m['event_log'] and m['keepalive'] and m['ok']) or m['failed']:
    raise SystemExit('Measurement failed: {}'.format(m['error_counts']))
if m['scenario'] in ('kbs-session', 'kbs-bearer', 'kbs-verify-get'):
    if not m.get('deferred_decrypt') or m['payload_bytes'] != 32:
        raise SystemExit('Unexpected resource handling')
PY
}

series() {
    local scenario=$1 deploy=$2
    shift 2
    local order c r backend
    for r in 1 2 3; do
        for c in "$@"; do
            order=(ffi rust)
            if (( r == 2 )); then order=(rust ffi); fi
            for backend in "${order[@]}"; do
                point "$scenario" "$backend-$deploy" "$c" "$r"
            done
        done
    done
}

suite=${2:?suite name}
[[ $suite =~ ^(smoke|signed|raw|attest|get|split|cookie|bearer)$ ]]
mkdir -p results
mkdir "results/$suite"
levels=(1 8 16 32 64 128)
case "$suite" in
    smoke)
        for b in ffi rust; do
            point as-verify "$b-rest" 2 1
            point as-verify-challenge "$b-rest" 2 1
            point kbs-verify-get "$b-builtin" 2 1
            point kbs-verify-get "$b-grpc" 2 1
            point kbs-session "$b-builtin" 2 1
            point kbs-bearer "$b-builtin" 2 1
        done ;;
    signed) series as-verify-challenge rest "${levels[@]}" ;;
    raw) series as-verify rest "${levels[@]}" ;;
    attest) series kbs-verify builtin "${levels[@]}" ;;
    get) series kbs-verify-get builtin "${levels[@]}" ;;
    split)
        series kbs-verify grpc 8 32 64
        series kbs-verify-get grpc 8 32 64 ;;
    cookie) series kbs-session builtin 1 8 32 64 ;;
    bearer) series kbs-bearer builtin 1 8 32 64 ;;
esac
