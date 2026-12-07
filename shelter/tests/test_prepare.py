import base64
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


RECIPE = Path(__file__).resolve().parents[1]


class PrepareTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.context = self.root / "context"
        # RFC 8032 test vector 1, public key only.
        der = bytes.fromhex("302a300506032b6570032100" +
                            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        self.public = self.root / "admin.pub"
        self.public.write_bytes(b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der) +
                                b"\n-----END PUBLIC KEY-----\n")
        self.lock = self.root / "release.json"
        checksums = {}
        for package in ("trustee", "trustee-frontend"):
            content = ("fixture " + package).encode()
            (self.root / (package + "-1.2.3-1.al8.x86_64.rpm")).write_bytes(content)
            checksums[package] = hashlib.sha256(content).hexdigest()
        self.lock.write_text(json.dumps({"tag": "v1.2.3", "rpm_version_release": "1.2.3-1.al8",
                                         "sha256": checksums}))

    def prepare(self, *options):
        return subprocess.run(["bash", str(RECIPE / "prepare.sh"), str(self.context), str(self.public),
                               "--release-lock", str(self.lock), "--rpm-dir", str(self.root), *options],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)

    def test_bare_metal(self):
        run = self.prepare("--target", "bare-metal", "--ntp-server", "time.site.example",
                           "--ntp-server", "192.0.2.123", "--pccs-url", "https://pccs.site.example")
        self.assertEqual(run.returncode, 0, run.stderr)
        config = yaml.safe_load((self.context / "shelter.yml").read_text())
        name = config["default_target"]
        self.assertEqual(name, "bare-metal")
        self.assertEqual(set(config["targets"]), {name})
        target = config["targets"][name]
        self.assertEqual((target["provider"], target["mode"], target["trust"], target["attestation"]),
                         ("qemu", "tdx", "confidential", "required"))
        self.assertNotIn("provider_options", target)
        self.assertEqual(target["publish"], ["127.0.0.1:8082:8082"])
        asset = config["artifact"]
        self.assertEqual(asset["image"]["rootfs"], "disk")
        trustiflux = asset["security"]["trustiflux"]
        agent = (self.context / trustiflux["aa"]["config_file"]).read_text()
        self.assertIn("[aa_instance.heartbeat]", agent)
        self.assertNotIn("aliyun_ecs", agent)
        self.assertFalse(trustiflux["api_server"]["allow_remote_resource_injection"])
        guest = self.context / "guest"
        self.assertEqual((guest / "pccs-url").read_text(), "https://pccs.site.example/sgx/certification/v4/\n")
        chrony = (guest / "chrony.conf").read_text()
        self.assertIn("server 192.0.2.123 iburst", chrony)
        self.assertIn("server time.site.example iburst", chrony)
        self.assertNotIn("aliyuncs.com", chrony)
        for role in ("admin", "client"):
            self.assertEqual((guest / ("trustee-" + role + ".acl")).read_text(),
                             "allow 127.0.0.1;\nallow 10.0.2.2/32;\ndeny all;\n")

    def test_default_ecs(self):
        run = self.prepare("192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32")
        self.assertEqual(run.returncode, 0, run.stderr)
        config = yaml.safe_load((self.context / "shelter.yml").read_text())
        self.assertEqual(config["default_target"], "production")
        target = config["targets"]["production"]
        self.assertEqual(target["provider"], "terraform-alicloud")
        self.assertEqual([r["cidr"] for r in target["provider_options"]["security_group"]["rules"]],
                         ["192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32"])
        self.assertFalse((self.context / "guest/bare-metal").exists())
        self.assertEqual((self.context / "guest/chrony.conf").read_bytes(), (RECIPE / "guest/chrony.conf").read_bytes())

    def test_heartbeat_record_is_a_single_http_header(self):
        cert = self.root / "ca.crt"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-nodes", "-keyout", str(self.root / "ca.key"), "-subj", "/CN=inventory-test",
                        "-out", str(cert)], check=True, stderr=subprocess.PIPE)
        der = subprocess.check_output(["openssl", "x509", "-in", str(cert), "-outform", "DER"])
        inventory = self.root / "inventory"
        for attempt in range(2):
            subprocess.run(["bash", str(RECIPE / "bare-metal/instance-info.sh"), str(cert), str(inventory)], check=True)
            record = (inventory / "instance_info.json").read_bytes()
            self.assertEqual(json.loads(record.decode())["instance_id"], hashlib.sha256(der).hexdigest())
            self.assertNotIn(b"\n", record)
            self.assertNotIn(b"\r", record)

    def test_incompatible_and_incomplete_inputs(self):
        for options in (("--external-attestation",), ("--region", "cn-beijing"), (),
                        ("--ntp-server", "bad\nserver injected", "--pccs-url", "https://pccs.site.example"),
                        ("--ntp-server", "fe80::1%a b", "--pccs-url", "https://pccs.site.example"),
                        ("--ntp-server", "ntp.site.example", "--pccs-url", "http://pccs.site.example")):
            with self.subTest(options=options):
                run = self.prepare("--target", "bare-metal", *options)
                self.assertNotEqual(run.returncode, 0)
                self.assertFalse(self.context.exists())


if __name__ == "__main__":
    unittest.main()
