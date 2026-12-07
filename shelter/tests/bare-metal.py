#!/usr/bin/env python3
"""Check a running Trustee QEMU TDVM inside the guest or via the host loopback HTTPS port."""

import argparse
from http.client import HTTPConnection, HTTPSConnection
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys


class ProbeError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ProbeError(message)


def guest():
    tdx = any(Path(p).is_char_device() for p in ("/dev/tdx_guest", "/dev/tdx-guest"))
    require(tdx or "tdx_guest" in Path("/proc/cpuinfo").read_text().split(), "TDX guest interface absent")
    for unit in ("trustee", "kbs", "as", "as-restful", "rvps", "trustee-gateway", "trustee-frontend"):
        result = subprocess.run(["systemctl", "is-active", "--quiet", unit])
        require(result.returncode == 0, "{}.service inactive".format(unit))
    clock = subprocess.run(["chronyc", "-n", "waitsync", "1", "0.1"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(clock.returncode == 0, "guest clock is not synchronized")
    print("PASS TDX guest interface, Trustee service group and synchronized clock", flush=True)


def grpc(port, rpc, message=b""):
    # A unary gRPC request is an uncompressed protobuf message preceded by
    # one compression byte and its four-byte big-endian length.
    frame = b"\0" + len(message).to_bytes(4, "big") + message
    proc = subprocess.run([
        "curl", "--disable", "--noproxy", "*", "--silent", "--max-time", "10",
        "--http2-prior-knowledge", "--header", "Content-Type: application/grpc",
        "--header", "TE: trailers", "--data-binary", "@-", "--dump-header", "-",
        "--output", "/dev/null", "http://127.0.0.1:{}/{}".format(port, rpc)
    ], input=frame, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    lines = [line.strip().lower() for line in proc.stdout.splitlines()]
    require(proc.returncode == 0 and b"http/2 200" in lines and b"grpc-status: 0" in lines,
            "gRPC call failed: {}".format(rpc))


def get(connection, path, status=200, media_types=()):
    try:
        connection.request("GET", path)
        response = connection.getresponse()
        require(response.status == status, "{} returned HTTP {}".format(path, response.status))
        if media_types:
            require(response.headers.get_content_type() in media_types, "{} has unexpected Content-Type".format(path))
        return response.read()
    finally:
        connection.close()


def backend_protocols(ca):
    grpc(50004, "attestation.AttestationService/ListAttestationPolicies")
    # Query only a probe key. A missing reference yields an empty successful response.
    key = b"shelter-health"
    grpc(50003, "reference.ReferenceValueProviderService/QueryReferenceValue",
         b"\x0a" + bytes([len(key)]) + key)
    cert = get(HTTPConnection("127.0.0.1", 50005, timeout=10), "/certificate")
    verified = subprocess.run(["openssl", "verify", "-CAfile", str(ca), "/dev/stdin"], input=cert,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(verified.returncode == 0, "REST AS signing certificate failed verification")
    print("PASS gRPC AS policy list, RVPS gRPC query and REST AS signing certificate", flush=True)


def frontend(ca):
    trust = ssl.create_default_context(cafile=str(ca))
    def https(path, status=200, media_types=()):
        return get(HTTPSConnection("127.0.0.1", 8082, timeout=10, context=trust), path, status, media_types)

    health = json.loads(https("/api/services-health").decode())
    for service in ("gateway", "as", "kbs", "rvps"):
        require(health.get(service, {}).get("status") == "ok", "{} health probe failed".format(service))
    # This Gateway health endpoint exercises the KBS protocol challenge. The
    # unauthenticated page must be readable while the management API requires a JWT.
    page = https("/login")
    module = re.search(rb'<script\b[^>]*\bsrc="(/assets/[\w.-]+\.js)"', page)
    require(b'id="root"' in page and module is not None, "Trustee login page missing JS application")
    require(https(module[1].decode("ascii"), media_types=("application/javascript", "text/javascript")),
            "frontend JavaScript bundle is empty")
    https("/api/rvps/query", 401)
    print("PASS HTTPS, KBS challenge, Gateway health, frontend assets and management authentication",
          flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ca-file", type=Path, default=Path("/var/lib/trustee-shelter/identity/ca.crt"))
    parser.add_argument("--from-host", action="store_true",
                        help="exercise the loopback HTTPS forward with the CA enrolled from the guest console")
    parser.add_argument("--admin-key", type=Path, help="guest-local test key; run the full TDX/UI suite")
    parser.add_argument("--chromium", help="path to a compatible Chromium executable")
    parser.add_argument("--client", default=str(Path(__file__).with_name("tdx-client.sh")),
                        help="native TDX reader or a private second-guest test runner")
    parser.add_argument("--instance-id", help="optional local AA heartbeat ID to check in the browser")
    args = parser.parse_args()
    try:
        if args.from_host and args.admin_key:
            parser.error("run the administrator browser inside the test guest")
        if args.instance_id and not args.admin_key:
            parser.error("--instance-id requires the full browser suite")
        if not args.from_host:
            guest()
            backend_protocols(args.ca_file)
        frontend(args.ca_file)
        if args.admin_key:
            # This is the same browser suite used by the ECS runner. Local QEMU
            # guests have no ECS metadata; the instance-list page still gets exercised.
            from acceptance import exercise_browser
            args.origin = "https://127.0.0.1:8082"
            args.management_only = False
            exercise_browser(args)
        else:
            print("Service checks passed. TDX quote, resource release and browser interactions are untested.")
    except ProbeError as error:
        sys.exit(str(error))
    except ssl.SSLError:
        sys.exit("TLS handshake failed. Check the instance CA, server certificate and clocks.")
    except Exception as error:
        # Browser exceptions can contain typed values; suppress response bodies and traces.
        sys.exit("Bare-metal acceptance failed ({})".format(type(error).__name__))
