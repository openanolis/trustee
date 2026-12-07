#!/bin/bash
set -euo pipefail
exec python3 - "$(dirname "$(realpath "$0")")" "$@" <<'PY'
import argparse
import base64
import hashlib
import ipaddress
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

source = Path(sys.argv.pop(1))
target_parser = argparse.ArgumentParser(add_help=False)
target_parser.add_argument("--target", choices=("ecs", "bare-metal"), default="ecs")
selected, _ = target_parser.parse_known_args()
bare_metal = selected.target == "bare-metal"
parser = argparse.ArgumentParser(prog="prepare.sh", parents=[target_parser],
                                 description="Prepare a Trustee Shelter build context.")
parser.add_argument("context", type=Path, help="new or empty build context directory")
parser.add_argument("admin_public_key", help="Ed25519 public PEM, or - for a guest-local interop key")
if not bare_metal:
    for name in ("admin_cidr", "client_cidr", "deployer_cidr"):
        parser.add_argument(name, type=ipaddress.IPv4Network, help="required for ECS")
parser.add_argument("--external-attestation", action="store_true",
                    help="use the isolated TDX interoperability target without Shelter launch appraisal")
parser.add_argument("--rpm-dir", type=Path, required=True, help="directory containing the locked AL3 x86_64 RPMs")
parser.add_argument("--release-lock", type=Path, default=source / "trustee-release.json",
                    help="Trustee release tag, RPM version-release and SHA-256 digests")
parser.add_argument("--region")
parser.add_argument("--pccs-url", help="HTTPS PCCS origin or full SGX certification v4 URL (default: regional Alibaba Cloud VPC PCCS)")
parser.add_argument("--ntp-server", action="append", default=[], metavar="HOST",
                    help="NTP address reachable from the bare-metal TDVM (repeatable)")
parser.add_argument("--zone", dest="zone_id")
parser.add_argument("--instance-type")
parser.add_argument("--vpc-id")
parser.add_argument("--vswitch-id")
args = parser.parse_args()

if bare_metal:
    if any((args.region, args.zone_id, args.instance_type, args.vpc_id, args.vswitch_id, args.external_attestation)):
        parser.error("cloud options and --external-attestation cannot be used with --target bare-metal")
    if not args.pccs_url or not args.ntp_server:
        parser.error("--target bare-metal requires --pccs-url and at least one --ntp-server")
    label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    for server in args.ntp_server:
        if "%" in server:
            parser.error("--ntp-server does not accept scoped IPv6 addresses")
        try:
            ipaddress.ip_address(server)
        except ValueError:
            if len(server) > 253 or not re.fullmatch(rf"{label}(?:\.{label})*\.?", server):
                parser.error("invalid --ntp-server: expected a DNS name or IP address")
else:
    networks = (args.admin_cidr, args.client_cidr, args.deployer_cidr)
    if args.ntp_server:
        parser.error("--ntp-server requires --target bare-metal")
    if any(network.prefixlen == 0 for network in networks):
        parser.error("supply a bounded IPv4 CIDR for each ECS role: admin, client and deployer")
if bool(args.vpc_id) != bool(args.vswitch_id):
    parser.error("supply both --vpc-id and --vswitch-id for an existing network")
if args.admin_public_key == "-" and not args.external_attestation:
    parser.error("a guest-local admin key requires explicit --external-attestation")
context = args.context.resolve()
if context == source or source in context.parents:
    parser.error("use a build context outside the recipe source directory")
if context.exists() and (not context.is_dir() or any(context.iterdir())):
    parser.error("build context already exists and is not empty")

packages = ("trustee", "trustee-frontend")
try:
    release = json.loads(args.release_lock.read_text())
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", release["tag"]):
        raise ValueError("invalid release tag")
    version_release = release["rpm_version_release"]
    if not re.fullmatch(r"[0-9][A-Za-z0-9._+~^]*-[A-Za-z0-9._+~^]+", version_release):
        raise ValueError("invalid RPM version-release")
    checksums = release["sha256"]
    if set(checksums) != set(packages) or any(
        not re.fullmatch(r"[0-9a-f]{64}", checksums[package]) for package in packages
    ):
        raise ValueError("expected one SHA-256 for each of trustee and trustee-frontend")
except (OSError, KeyError, TypeError, ValueError) as err:
    parser.error(f"invalid release lock {args.release_lock}: {err}")
rpm_version_arch = f"{version_release}.x86_64"

def public_key():
    pem = Path(args.admin_public_key).read_bytes().strip()
    match = re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+?)\s+-----END PUBLIC KEY-----", pem)
    if match:
        der = base64.b64decode(b"".join(match[1].split()), validate=True)
        # RFC 8410 SubjectPublicKeyInfo for Ed25519, followed by the 32-byte public key.
        if len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b6570032100")):
            return b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der) + b"\n-----END PUBLIC KEY-----\n"
    parser.error("expected one PEM-encoded Ed25519 public key")

def write_acl(path, network):
    cidrs = dict.fromkeys(("127.0.0.1", str(network)))
    path.write_text("".join(f"allow {cidr};\n" for cidr in cidrs) + "deny all;\n")

config = yaml.safe_load((source / "shelter.yml").read_text())
if bare_metal:
    artifact = config["artifact"]
    # Local QEMU uses the current Shelter V2 schema. The ECS recipe is pinned to its original release.
    artifact["image"]["rootfs"] = artifact["image"].pop("kind")
    trustiflux = artifact["security"]["implementation"]["trustiflux"]
    trustiflux["aa"] = {"config_file": "guest/bare-metal/attestation-agent.toml"}
    artifact["security"] = {"trustiflux": trustiflux}
    artifact["files"].append({"source": "guest/bare-metal/inventory.conf",
                              "destination": "/etc/systemd/system/attestation-agent.service.d/inventory.conf"})
    config["default_target"] = "bare-metal"
    config["targets"] = {"bare-metal": {
        "provider": "qemu", "mode": "tdx", "trust": "confidential", "attestation": "required",
        "resources": {"cpus": 4, "memory": "4GiB"}, "publish": ["127.0.0.1:8082:8082"],
    }}
    # QEMU user networking translates host loopback connections to its guest-visible gateway.
    # Shelter separately allocates a loopback-only host port for the guest evidence API on 8006.
    admin_network = client_network = ipaddress.IPv4Network("10.0.2.2/32")
    pccs = args.pccs_url
else:
    target = config["targets"]["production"]
    provider = target["provider_options"]
    for key in ("region", "zone_id", "instance_type", "vpc_id", "vswitch_id"):
        if getattr(args, key):
            provider[key] = getattr(args, key)
    pccs = args.pccs_url or f"https://sgx-dcap-server-vpc.{provider['region']}.aliyuncs.com"
    if args.external_attestation:
        config["default_target"] = "tdx-interop"
        config["targets"] = {"tdx-interop": target}
        target.update(trust="verified", attestation="disabled")
        provider.update(cc_mode="tdx", attestation_authority="external")
    rules = provider["security_group"]["rules"]
    for rule, network in zip(rules, networks):
        rule["cidr"] = str(network)
    if args.admin_cidr == args.client_cidr:
        rules.pop(1)
    admin_network, client_network, _ = networks
origin = r"https://(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]+)?"
certification = r"(?:(?:/[A-Za-z0-9._~-]+)*/sgx/certification/v4)?/?"
if not re.fullmatch(origin + certification, pccs):
    parser.error("--pccs-url must be an HTTPS origin or a URL ending in /sgx/certification/v4/")
pccs = pccs.rstrip("/")
if not pccs.endswith("/sgx/certification/v4"):
    pccs += "/sgx/certification/v4"

context.parent.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory(dir=context.parent) as tmp:
    output = Path(tmp) / "context"
    guest = output / "guest"
    shutil.copytree(source / "guest", guest)
    if bare_metal:
        shutil.copytree(source / "bare-metal", guest / "bare-metal")
        chrony = guest / "chrony.conf"
        common = [line for line in chrony.read_text().splitlines() if not line.startswith(("#", "server "))]
        servers = [f"server {host} iburst" for host in dict.fromkeys(args.ntp_server)]
        chrony.write_text("\n".join(servers + common) + "\n")
    shutil.copy2(source / "configure-image.sh", output)
    (guest / "pccs-url").write_text(pccs + "/\n")
    if args.admin_public_key == "-":
        (guest / "interop-local-admin").touch()
    else:
        (guest / "admin.pub").write_bytes(public_key())
    write_acl(guest / "trustee-admin.acl", admin_network)
    write_acl(guest / "trustee-client.acl", client_network)
    rpms = guest / "rpms"
    rpms.mkdir()
    for package in packages:
        name = f"{package}-{rpm_version_arch}.rpm"
        path = rpms / name
        try:
            shutil.copyfile(args.rpm_dir / name, path)
        except OSError as err:
            parser.error(f"cannot stage locked RPM {name}: {err}")
        if hashlib.sha256(path.read_bytes()).hexdigest() != checksums[package]:
            parser.error(f"unexpected SHA256 for {name}")
    (guest / "rpm-version-arch").write_text(rpm_version_arch + "\n")
    (output / "shelter.yml").write_text(yaml.safe_dump(config, default_flow_style=False))
    output.rename(context)
print(f"{context / 'shelter.yml'} (target {config['default_target']})")
PY
