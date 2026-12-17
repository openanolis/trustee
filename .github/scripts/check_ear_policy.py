#!/usr/bin/env python3
"""Check common fail-open patterns in EAR policies using OPA's parsed AST."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


DIMENSIONS = {"hardware", "configuration", "executables", "file_system"}
COLLECTION_TYPES = {"array", "object", "set"}
COMMENTED_ASSERTION = re.compile(
    r"(?:not\s+)?(?:input(?:\.\w+|\[[^\]]+\])+\s*(?:==|!=|<=|>=|<|>|in\b)"
    r"|(?:count|regex\.match|validate_\w+)\s*\()"
)
SNP_OPTIONAL_ASSERTIONS = {
    f'input.snp.{field} in query_reference_value("snp.{field}")'
    for field in (
        "measurement",
        "reported_tcb_bootloader",
        "reported_tcb_tee",
        "reported_tcb_snp",
        "reported_tcb_microcode",
        "reported_tcb_fmc",
    )
}


def parse_policy(path):
    result = subprocess.run(
        ["opa", "parse", "--format=json", "--json-include=locations,-comments", str(path)],
        check=True,
        stdout=subprocess.PIPE,
    )
    return json.loads(result.stdout)


def ref_path(term):
    if term.get("type") == "ref":
        return tuple(part["value"] for part in term["value"])
    if term.get("type") == "var":
        return (term["value"],)
    return ()


def without_locations(node):
    if isinstance(node, dict):
        return {key: without_locations(value) for key, value in node.items() if key != "location"}
    if isinstance(node, list):
        return [without_locations(item) for item in node]
    return node


def every_has_nonempty_domain(domain, body):
    if domain["type"] in COLLECTION_TYPES:
        return bool(domain["value"])

    domain = without_locations(domain)
    for expression in body:
        terms = expression["terms"]
        if expression.get("negated") or expression.get("with"):
            continue
        if not isinstance(terms, list) or len(terms) != 3:
            continue

        operator, lhs, rhs = terms
        operation = ref_path(operator)
        if operation in (("assign",), ("eq",), ("equal",)):
            if without_locations(lhs) == domain and rhs["type"] in COLLECTION_TYPES and rhs["value"]:
                return True

        if lhs["type"] == "call" and rhs["type"] == "number":
            call = lhs["value"]
            if len(call) != 2 or ref_path(call[0]) != ("count",):
                continue
            if without_locations(call[1]) != domain:
                continue
            if operation == ("gt",) and rhs["value"] >= 0:
                return True
            if operation == ("gte",) and rhs["value"] >= 1:
                return True
    return False


def bodies(node):
    if isinstance(node, dict):
        if "body" in node:
            yield node["body"]
        for key, value in node.items():
            if key != "location":
                yield from bodies(value)
    elif isinstance(node, list):
        for item in node:
            yield from bodies(item)


def is_selector_or_true(expression):
    term = expression["terms"]
    if not isinstance(term, dict):
        return False
    if term.get("type") == "boolean":
        return term["value"] != expression.get("negated", False)
    return ref_path(term)[:1] == ("input",)


def is_snp_verifier_exception(name, value, body):
    return (
        (name, value) in {("hardware", 2), ("executables", 3)}
        and len(body) == 1
        and not body[0].get("negated")
        and not body[0].get("with")
        and isinstance(body[0]["terms"], dict)
        and ref_path(body[0]["terms"]) == ("input", "snp")
    )


def diagnostics(policy, source, allow_snp_verifier_only=False):
    for rule in policy.get("rules", []):
        for body in bodies(rule):
            for expression in body:
                terms = expression["terms"]
                if isinstance(terms, dict) and "domain" in terms:
                    if not every_has_nonempty_domain(terms["domain"], body):
                        yield expression["location"]["row"], "every requires a non-empty domain"

        name = rule["head"].get("name")
        while rule is not None:
            head, body = rule["head"], rule["body"]
            term = head.get("value", {})
            if name in DIMENSIONS and term.get("type") == "number":
                value = term["value"]
                if -32 <= value < 32 and not -1 <= value <= 1:
                    exception = allow_snp_verifier_only and is_snp_verifier_exception(name, value, body)
                    if not exception and all(is_selector_or_true(item) for item in body):
                        yield head["location"]["row"], f"affirming {name} requires an evidence check"
            rule = rule.get("else")

    for row, line in enumerate(source.splitlines(), 1):
        line = line.strip()
        if line.startswith("#"):
            comment = line[1:].strip()
            if allow_snp_verifier_only and comment in SNP_OPTIONAL_ASSERTIONS:
                continue
            if COMMENTED_ASSERTION.match(comment):
                yield row, "commented-out security assertion"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", nargs="+", type=Path)
    parser.add_argument(
        "--allow-snp-verifier-only",
        action="store_true",
        help="allow the built-in verifier-only SNP hardware and executables decisions",
    )
    args = parser.parse_args()

    failed = False
    for path in args.policy:
        try:
            policy = parse_policy(path)
            source = path.read_text(encoding="utf-8")
        except OSError as error:
            parser.exit(1, f"{error}\n")
        except subprocess.CalledProcessError:
            failed = True
            continue
        for line, message in diagnostics(policy, source, args.allow_snp_verifier_only):
            print(f"{path}:{line}: {message}", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
