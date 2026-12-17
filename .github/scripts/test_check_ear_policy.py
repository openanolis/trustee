import tempfile
from pathlib import Path
import unittest

from check_ear_policy import diagnostics, parse_policy


class CheckEarPolicyTest(unittest.TestCase):
    def check(self, rules, **options):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "default.rego"
            source = f"package policy\n\n{rules}\n"
            path.write_text(source, encoding="utf-8")
            return [message for _, message in diagnostics(parse_policy(path), source, **options)]

    def test_nonempty_literal_and_assignment(self):
        self.assertEqual(
            self.check(
                '''
                safe if {
                    every item in ["boot"] { is_string(item) }
                    components := {"kernel", "initrd"}
                    every item in components { is_string(item) }
                }
                '''
            ),
            [],
        )

    def test_empty_literal(self):
        self.assertEqual(
            self.check('empty if { every item in [] { is_string(item) } }'),
            ["every requires a non-empty domain"],
        )

    def test_dynamic_domain_must_be_checked_in_the_same_body(self):
        prefix = '''
            validate(items) if {
                filtered := [item | some item in items; is_string(item)]
        '''
        suffix = '''
                every item in filtered { item != "" }
            }
        '''
        for guard in ("count(filtered) > 0", "count(filtered) >= 1"):
            with self.subTest(guard=guard):
                self.assertEqual(self.check(f"{prefix}{guard}{suffix}"), [])
        for guard in (
            "",
            "count(items) > 0",
            "count(filtered) >= 0",
            "not count(filtered) > 0",
            "checks := [true | count(filtered) > 0]; is_array(checks)",
        ):
            with self.subTest(guard=guard):
                self.assertEqual(
                    self.check(f"{prefix}{guard}{suffix}"),
                    ["every requires a non-empty domain"],
                )

    def test_affirming_rule_requires_active_evidence_check(self):
        self.assertEqual(
            self.check(
                '''
                default hardware := 2
                configuration := 2 if {
                    input.example
                }
                executables := 3 if { input.example.measurement == data.reference.measurement }
                file_system := 0 if { input.example }
                '''
            ),
            [
                "affirming hardware requires an evidence check",
                "affirming configuration requires an evidence check",
            ],
        )

    def test_affirming_else_branch(self):
        self.assertEqual(
            self.check("hardware := 97 if { input.unknown } else := 2 if { input.example }"),
            ["affirming hardware requires an evidence check"],
        )

    def test_explicit_snp_exception_has_narrow_scope(self):
        rules = """
            hardware := 2 if { input.snp }
            executables := 3 if { input.snp }
            configuration := 2 if { input.snp }
            file_system := 2 if { input.example }
        """
        self.assertEqual(len(self.check(rules)), 4)
        self.assertEqual(
            self.check(rules, allow_snp_verifier_only=True),
            [
                "affirming configuration requires an evidence check",
                "affirming file_system requires an evidence check",
            ],
        )

    def test_commented_out_assertions_with_other_evidence_checks(self):
        self.assertEqual(
            self.check(
                '''
                configuration := 2 if {
                    input.example.approved == true
                    # input.example.security_flag == true
                    # input.example.device_id in data.reference.device_ids
                    # validate_boot_measurements(input.example.events)
                    # count(input.example.events) > 0
                    # Check the configuration approved by the caller.
                }
                '''
            ),
            ["commented-out security assertion"] * 4,
        )

    def test_snp_comment_exception_is_exact(self):
        rules = '''
            default hardware := 97
            # input.snp.measurement in query_reference_value("snp.measurement")
            # input.snp.policy_debug_allowed == "0"
        '''
        self.assertEqual(self.check(rules), ["commented-out security assertion"] * 2)
        self.assertEqual(
            self.check(rules, allow_snp_verifier_only=True),
            ["commented-out security assertion"],
        )


if __name__ == "__main__":
    unittest.main()
