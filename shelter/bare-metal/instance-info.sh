#!/bin/bash
set -euo pipefail

# AA adds this inventory record to its heartbeat. KBS authorization uses the TDX evidence.
inventory=$2
digest=$(openssl x509 -in "$1" -outform DER | sha256sum)
instance_id=${digest%% *}
[[ $instance_id =~ ^[0-9a-f]{64}$ ]]
install -d -m 0755 "$inventory"
record=$(mktemp "$inventory/.instance_info.XXXXXXXX")
trap 'rm -f -- "$record"' EXIT
# AA sends the file verbatim as an HTTP header, including any trailing newline.
printf '{"instance_id":"%s","instance_name":"Trustee TDVM"}' "$instance_id" > "$record"
chmod 0644 "$record"
mv -fT "$record" "$inventory/instance_info.json"
