#!/usr/bin/env bash
set -euo pipefail
umask 077
case "${SERVER_IP:?set SERVER_IP to the private verifier IPv4 address}" in
    10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) ;;
    *) echo "Expected a private IPv4 address" >&2; exit 1 ;;
esac
[[ $SERVER_IP =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
mkdir sustained
for backend in ffi rust; do
    port=8082
    if [[ $backend == rust ]]; then port=8083; fi
    GODEBUG=asyncpreemptoff=1 ./trustee-tdx-perf --scenario as-verify \
        --group "$backend-rest" --url "http://$SERVER_IP:$port" --corpus 32 \
        --concurrency 8 --warmup 3s --duration 60s --timeout 10s \
        --out "sustained/$backend.json" --raw "sustained/$backend.csv.gz"
    python3 - "$backend" <<'CHECK'
import sys,json
x=json.load(open('sustained/'+sys.argv[1]+'.json'))
if not x['event_log'] or x['failed'] or not x['ok']:
    raise SystemExit('Invalid sustained measurement')
print(sys.argv[1],x['ok'],x['throughput_ops_s'])
CHECK
done
