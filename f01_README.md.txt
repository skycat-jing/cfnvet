# cfnvet

Static review of AWS CloudFormation templates without deploying anything.
It reads YAML or JSON templates with a small built-in reader and points at the
things that show up again and again in real stacks: wildcard IAM actions and
resources, policies that open a resource to everyone, public S3 ACLs, security
groups open to the internet, unencrypted volumes and databases, literal
passwords in properties and parameters, and stateful resources that vanish on
the next stack delete.

Standard library only. No AWS account, no `cfn-lint` rules to configure.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `iam-wildcard-action` | high | An Allow statement has `Action: "*"`. |
| `public-principal` | high | A statement uses `Principal: "*"` (or a wildcard under `AWS`). |
| `public-s3-acl` | high | A bucket sets `AccessControl` to `PublicRead`, `PublicReadWrite` or `AuthenticatedRead`. |
| `open-ssh-ingress` | high | Security group ingress is open to `0.0.0.0/0` or `::/0` on 22, 3389 or every protocol. |
| `public-db-instance` | high | An RDS instance sets `PubliclyAccessible: true`. |
| `hardcoded-secret` | high | A secret-named property, or secret parameter `Default`, is a literal value. |
| `iam-wildcard-resource` | medium | An Allow statement has `Resource: "*"`. |
| `open-ingress` | medium | Security group ingress is open to the world on any other port. |
| `unencrypted-storage` | medium | An EBS volume or RDS instance lacks `Encrypted` / `StorageEncrypted: true`. |
| `parameter-secret-noecho` | medium | A secret-named parameter has no `NoEcho: true`. |
| `admin-managed-policy` | medium | Attaches `AdministratorAccess` or `PowerUserAccess`. |
| `log-retention-missing` | low | A log group has no `RetentionInDays`. |
| `missing-deletion-policy` | low | An S3 bucket, DynamoDB table or RDS instance has no `DeletionPolicy`. |
| `rds-backup-disabled` | low | An RDS instance sets `BackupRetentionPeriod: 0`. |
| `hardcoded-account-id` | low | A literal 12-digit account id appears inside an ARN. |

Values that start with `!` (short-form intrinsics such as `!Ref`), use a
dynamic reference (`{{resolve:...}}`) or a substitution (`${...}`) are not
reported as hardcoded secrets. `Deny` statements are not reported as wildcard
IAM.

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m cfnvet --help
```

## Usage

```console
$ cfnvet templates/
$ cfnvet stack.yaml
$ cfnvet template.json --format json
$ cfnvet infra/ --fail-on medium
$ cfnvet --list-rules
```

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1 (default `high`).
- `--list-rules` - print every rule id and its severity, then exit.

Exit codes: `0` no finding at or above `--fail-on`, `1` at least one finding,
`2` no readable CloudFormation template.

Directories are walked for `.json`, `.yaml`, `.yml`, `.template` and `.cfn`
files; `.git`, `.venv`, `venv` and `node_modules` are skipped. Files ending in
`.json`, or whose first character is `{`, are read as JSON; anything else is
read as YAML. Documents without a `Resources` mapping are skipped.

## What gets analysed

- `Resources`: IAM policies (inline `Policies`, `PolicyDocument`s,
  resource-based policies), S3 buckets and policies, security group ingress
  (inline and as `AWS::EC2::SecurityGroupIngress`), RDS instances, EBS
  volumes, log groups, IAM roles/users/groups and their managed policies.
- `Parameters`: secret-named parameters (`*Password*`, `*Token*`, `*Secret*`,
  `*ApiKey*`, `*Credential*`, ...) for `NoEcho` and literal defaults.
- IAM statements are found anywhere under a resource's properties, so a
  policy nested in a bucket policy, queue policy, KMS key policy or role
  policy is checked the same way.

The YAML reader covers block mappings and sequences, inline lists, quoted and
plain scalars, comments, block scalars (`|` and `>`), multi-document files
and short-form intrinsics (`!Ref` and friends, kept as strings). Anchors,
aliases and flow mappings are not expanded.

## Example

`examples/template.yaml` in this repository:

```console
$ cfnvet examples --fail-on high
HIGH template.yaml                iam-wildcard-action
       policy statement allows Action "*"
       AppRole (AWS::IAM::Role)
HIGH template.yaml                public-principal
       policy statement uses Principal "*"
       BucketPolicy (AWS::S3::BucketPolicy)
HIGH template.yaml                public-s3-acl
       bucket sets AccessControl: PublicRead
       WebBucket (AWS::S3::Bucket)
HIGH template.yaml                open-ssh-ingress
       ingress open to 0.0.0.0/0 on an admin port
       WebSecurityGroup (AWS::EC2::SecurityGroup)
HIGH template.yaml                public-db-instance
       RDS instance sets PubliclyAccessible: true
       AppDatabase (AWS::RDS::DBInstance)
HIGH template.yaml                hardcoded-secret
       MasterUserPassword is a literal value; use NoEcho + !Ref or a dynamic reference
       AppDatabase (AWS::RDS::DBInstance)
...
summary: 6 high, 6 medium, 5 low in 2 template(s) from 2 file(s)
```

`examples/clean.yaml` produces no findings:

```console
$ cfnvet examples/clean.yaml
cfnvet: no findings in 1 template(s) from 1 file(s)
```

The text output prints one block per finding; `--format json` returns an
object with `files_scanned`, `templates_scanned`, `summary` (counts by
severity) and `findings` (each with `rule`, `severity`, `message`, `subject`
and `source`).

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

## Limitations

cfnvet is static and heuristic. It does not resolve `Conditions`, parameters
or nested stacks, does not check `AWS::Serverless` (`SAM`) resources, and
reads YAML with a subset parser rather than a full YAML 1.2 library. Findings
are clues for review, not a proof of a working exploit.

## License

MIT
