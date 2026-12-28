"""Command line entry point for cfnvet."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, List, Optional

from .report import SEVERITY_RANK, render_json, render_text
from .rules import RULE_IDS, RULE_SEVERITY, analyse_template, sort_findings
from .yamlmini import YamlError, parse_yaml

TEMPLATE_SUFFIXES = (".json", ".yaml", ".yml", ".template", ".cfn")


def expand_targets(targets: List[str]) -> List[str]:
    paths: List[str] = []
    for target in targets:
        if os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in (".git", ".venv", "venv", "node_modules"))
                for name in sorted(files):
                    if name.lower().endswith(TEMPLATE_SUFFIXES):
                        paths.append(os.path.join(root, name))
            continue
        paths.append(target)
    unique: List[str] = []
    for path in paths:
        if path not in unique:
            unique.append(path)
    return unique


def load_templates(path: str) -> List[Any]:
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    if path.lower().endswith(".json"):
        return [json.loads(text)]
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            return [json.loads(text)]
        except ValueError:
            pass
    return parse_yaml(text)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cfnvet",
        description=(
            "Static review of AWS CloudFormation templates: wildcard IAM, public "
            "bundles, open ingress, unencrypted storage and hardcoded secrets."
        ),
    )
    parser.add_argument(
        "targets",
        nargs="*",
        default=["."],
        help="template files or a directory (default: current directory)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "never"),
        default="high",
        help="lowest severity that makes the exit code 1 (default: high)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print every rule id and its severity, then exit",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULE_IDS:
            print(f"{rule:<28} {RULE_SEVERITY[rule]}")
        return 0

    targets = expand_targets(args.targets)
    if not targets:
        print("cfnvet: no template files found", file=sys.stderr)
        return 2

    findings = []
    files_scanned = 0
    templates_scanned = 0
    for path in targets:
        try:
            templates = load_templates(path)
        except OSError as exc:
            print(f"cfnvet: cannot read {path}: {exc}", file=sys.stderr)
            continue
        except (json.JSONDecodeError, YamlError) as exc:
            print(f"cfnvet: {path}: {exc}", file=sys.stderr)
            continue
        files_scanned += 1
        for template in templates:
            if not isinstance(template, dict) or "Resources" not in template:
                continue
            templates_scanned += 1
            for finding in analyse_template(template):
                finding.source = os.path.basename(path)
                findings.append(finding)

    if templates_scanned == 0:
        print("cfnvet: no CloudFormation templates found", file=sys.stderr)
        return 2

    findings = sort_findings(findings)
    if args.format == "json":
        print(render_json(findings, files_scanned, templates_scanned))
    else:
        print(render_text(findings, files_scanned, templates_scanned))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[args.fail_on]
    for finding in findings:
        if SEVERITY_RANK.get(finding.severity, 0) >= threshold:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
