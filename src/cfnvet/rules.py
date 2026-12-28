"""Rules for cfnvet: AWS CloudFormation template checks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

RULE_SEVERITY: Dict[str, str] = {
    "iam-wildcard-action": "high",
    "public-principal": "high",
    "public-s3-acl": "high",
    "open-ssh-ingress": "high",
    "public-db-instance": "high",
    "hardcoded-secret": "high",
    "iam-wildcard-resource": "medium",
    "open-ingress": "medium",
    "unencrypted-storage": "medium",
    "parameter-secret-noecho": "medium",
    "admin-managed-policy": "medium",
    "log-retention-missing": "low",
    "missing-deletion-policy": "low",
    "rds-backup-disabled": "low",
    "hardcoded-account-id": "low",
}

RULE_IDS = list(RULE_SEVERITY.keys())

SECRET_KEY_PARTS = (
    "password",
    "passwd",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "accesskey",
    "secret_key",
    "secretkey",
    "private_key",
    "privatekey",
    "credential",
    "client_secret",
    "clientsecret",
)

STATEFUL_TYPES = {
    "AWS::S3::Bucket",
    "AWS::DynamoDB::Table",
    "AWS::RDS::DBInstance",
}

ADMIN_POLICIES = ("AdministratorAccess", "PowerUserAccess")

SSH_PORTS = (22, 3389)

PUBLIC_ACLS = {"PublicRead", "PublicReadWrite", "AuthenticatedRead"}

ACCOUNT_ARN = re.compile(r"arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d{12}):")


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    line: int = 0
    subject: str = ""
    source: str = ""

    def as_dict(self) -> Dict[str, str]:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "message": self.message,
            "line": self.line,
            "subject": self.subject,
            "source": self.source,
        }


def _finding(rule: str, message: str, subject: str) -> Finding:
    return Finding(rule=rule, severity=RULE_SEVERITY[rule], message=message, subject=subject)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def is_true(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return False


def is_secret_key(name: str) -> bool:
    lowered = name.lower()
    if any(part in lowered for part in SECRET_KEY_PARTS):
        return True
    return lowered == "secret" or lowered.endswith("_secret") or lowered.endswith("secret")


def is_literal(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    if text.startswith("!"):
        return False
    if "{{resolve" in text or "${" in text:
        return False
    return True


def walk_strings(node: Any) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for value in node.values():
            yield from walk_strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk_strings(item)


def iter_policy_statements(node: Any) -> Iterator[Dict[str, Any]]:
    """Yield every IAM statement dict found anywhere under node."""
    if isinstance(node, dict):
        if "Statement" in node:
            statements = node.get("Statement")
            for statement in statements if isinstance(statements, list) else [statements]:
                if isinstance(statement, dict):
                    yield statement
        for value in node.values():
            yield from iter_policy_statements(value)
    elif isinstance(node, list):
        for item in node:
            yield from iter_policy_statements(item)


def _as_list(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value
    return [value] if value is not None else []


def _principal_is_wildcard(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for key in ("AWS", "Service", "Federated", "CanonicalUser"):
            for value in _as_list(principal.get(key)):
                if value == "*":
                    return True
                if isinstance(value, str) and value.strip() in ("*", "arn:aws:iam::*:root"):
                    return True
    return False


def _check_policies(resource_id: str, resource_type: str, props: Any, findings: List[Finding]) -> None:
    subject = f"{resource_id} ({resource_type})"
    for statement in iter_policy_statements(props):
        if _str(statement.get("Effect")).lower() == "deny":
            continue
        actions = [str(a) for a in _as_list(statement.get("Action"))]
        if "*" in actions:
            findings.append(
                _finding(
                    "iam-wildcard-action",
                    "policy statement allows Action \"*\"",
                    subject,
                )
            )
        resources = [str(r) for r in _as_list(statement.get("Resource"))]
        if "*" in resources:
            findings.append(
                _finding(
                    "iam-wildcard-resource",
                    "policy statement applies to Resource \"*\"",
                    subject,
                )
            )
        if _principal_is_wildcard(statement.get("Principal")):
            findings.append(
                _finding(
                    "public-principal",
                    "policy statement uses Principal \"*\"",
                    subject,
                )
            )


def _port_covers(entry: Dict[str, Any], port: int) -> bool:
    protocol = entry.get("IpProtocol")
    if str(protocol) in ("-1", "all", "All"):
        return True
    from_port = entry.get("FromPort")
    to_port = entry.get("ToPort", from_port)
    try:
        return int(from_port) <= port <= int(to_port)
    except (TypeError, ValueError):
        return False


def _check_ingress(entry: Any, subject: str, findings: List[Finding]) -> None:
    entry = _dict(entry)
    if not entry:
        return
    cidrs = []
    if entry.get("CidrIp") == "0.0.0.0/0":
        cidrs.append("0.0.0.0/0")
    if entry.get("CidrIpv6") == "::/0":
        cidrs.append("::/0")
    if not cidrs:
        return
    if any(_port_covers(entry, port) for port in SSH_PORTS):
        rule = "open-ssh-ingress"
        ports = "an admin port"
    else:
        rule = "open-ingress"
        from_port = entry.get("FromPort")
        to_port = entry.get("ToPort", from_port)
        if str(entry.get("IpProtocol")) in ("-1", "all", "All"):
            ports = "every port"
        elif from_port is not None and to_port is not None and from_port != to_port:
            ports = f"ports {from_port}-{to_port}"
        else:
            ports = f"port {from_port if from_port is not None else to_port}"
    for cidr in cidrs:
        findings.append(
            _finding(rule, f"ingress open to {cidr} on {ports}", subject)
        )


def _walk_literal_secrets(node: Any, path: str, subject: str, findings: List[Finding]) -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and is_secret_key(key) and is_literal(value):
                findings.append(
                    _finding(
                        "hardcoded-secret",
                        f"{path}{key} is a literal value; use NoEcho + !Ref or a dynamic reference",
                        subject,
                    )
                )
            else:
                _walk_literal_secrets(value, f"{path}{key}.", subject, findings)
    elif isinstance(node, list):
        for index, item in enumerate(node):
            _walk_literal_secrets(item, f"{path}[{index}].", subject, findings)


def analyse_resource(resource_id: str, resource: Dict[str, Any]) -> List[Finding]:
    resource_type = _str(resource.get("Type"))
    props = _dict(resource.get("Properties"))
    subject = f"{resource_id} ({resource_type})"
    findings: List[Finding] = []

    _check_policies(resource_id, resource_type, props, findings)
    _walk_literal_secrets(props, "", subject, findings)

    if resource_type == "AWS::S3::Bucket":
        acl = _str(props.get("AccessControl"))
        if acl in PUBLIC_ACLS:
            findings.append(
                _finding("public-s3-acl", f"bucket sets AccessControl: {acl}", subject)
            )

    if resource_type == "AWS::EC2::SecurityGroup":
        ingress = props.get("SecurityGroupIngress")
        for entry in ingress if isinstance(ingress, list) else [ingress]:
            _check_ingress(entry, subject, findings)
    if resource_type == "AWS::EC2::SecurityGroupIngress":
        _check_ingress(props, subject, findings)

    if resource_type == "AWS::RDS::DBInstance":
        if is_true(props.get("PubliclyAccessible")):
            findings.append(
                _finding("public-db-instance", "RDS instance sets PubliclyAccessible: true", subject)
            )
        if not is_true(props.get("StorageEncrypted")):
            findings.append(
                _finding("unencrypted-storage", "RDS instance has no StorageEncrypted: true", subject)
            )
        if str(props.get("BackupRetentionPeriod")) == "0":
            findings.append(
                _finding("rds-backup-disabled", "RDS instance sets BackupRetentionPeriod: 0", subject)
            )

    if resource_type == "AWS::EC2::Volume" and not is_true(props.get("Encrypted")):
        findings.append(
            _finding("unencrypted-storage", "EBS volume has no Encrypted: true", subject)
        )

    if resource_type == "AWS::Logs::LogGroup" and props.get("RetentionInDays") is None:
        findings.append(
            _finding("log-retention-missing", "log group has no RetentionInDays", subject)
        )

    if resource_type in STATEFUL_TYPES and not resource.get("DeletionPolicy"):
        findings.append(
            _finding(
                "missing-deletion-policy",
                f"{resource_type} has no DeletionPolicy",
                subject,
            )
        )

    if resource_type in ("AWS::IAM::Role", "AWS::IAM::User", "AWS::IAM::Group"):
        for arn in _as_list(props.get("ManagedPolicyArns")):
            if isinstance(arn, str) and any(policy in arn for policy in ADMIN_POLICIES):
                findings.append(
                    _finding("admin-managed-policy", f"attaches {arn}", subject)
                )

    for text in walk_strings(props):
        for match in ACCOUNT_ARN.finditer(text):
            findings.append(
                _finding(
                    "hardcoded-account-id",
                    f"literal account id {match.group(1)} in {match.group(0)}; use !Ref AWS::AccountId",
                    subject,
                )
            )

    return findings


def analyse_parameters(parameters: Any) -> List[Finding]:
    findings: List[Finding] = []
    for name, definition in _dict(parameters).items():
        definition = _dict(definition)
        if not is_secret_key(str(name)):
            continue
        subject = f"parameter {name}"
        if not is_true(definition.get("NoEcho")):
            findings.append(
                _finding("parameter-secret-noecho", "secret parameter has no NoEcho: true", subject)
            )
        if is_literal(definition.get("Default")):
            findings.append(
                _finding("hardcoded-secret", "secret parameter has a literal Default value", subject)
            )
    return findings


def analyse_template(template: Any) -> List[Finding]:
    """Analyse a parsed CloudFormation template (JSON or YAML mapping)."""
    if not isinstance(template, dict):
        return []
    findings: List[Finding] = []
    if "Parameters" in template:
        findings.extend(analyse_parameters(template.get("Parameters")))
    for resource_id, resource in _dict(template.get("Resources")).items():
        if isinstance(resource, dict):
            findings.extend(analyse_resource(str(resource_id), resource))
    return findings


def sort_findings(findings: List[Finding]) -> List[Finding]:
    order = {rule: index for index, rule in enumerate(RULE_IDS)}
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), order.get(f.rule, 999), f.source, f.subject),
    )
