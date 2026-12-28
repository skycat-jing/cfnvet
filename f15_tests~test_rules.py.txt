import unittest

from cfnvet.rules import analyse_parameters, analyse_resource, analyse_template, sort_findings
from cfnvet.yamlmini import parse_yaml


def template(resources_yaml, extra=""):
    text = "AWSTemplateFormatVersion: '2010-09-09'\n" + extra + "Resources:\n" + resources_yaml
    return parse_yaml(text)[0]


def rules_of(text):
    findings = []
    for document in parse_yaml(text):
        findings.extend(analyse_template(document))
    return [f.rule for f in sort_findings(findings)]


def findings_of(text):
    findings = []
    for document in parse_yaml(text):
        findings.extend(analyse_template(document))
    return sort_findings(findings)


def resource(kind, body):
    return template("  R:\n    Type: " + kind + "\n    Properties:\n" + body)


class IamTest(unittest.TestCase):
    def test_wildcard_action_and_resource(self):
        doc = resource(
            "AWS::IAM::Role",
            "      Policies:\n"
            "        - PolicyName: p\n"
            "          PolicyDocument:\n"
            "            Statement:\n"
            "              - Effect: Allow\n"
            "                Action: '*'\n"
            "                Resource: '*'\n",
        )
        ids = [f.rule for f in analyse_template(doc)]
        self.assertIn("iam-wildcard-action", ids)
        self.assertIn("iam-wildcard-resource", ids)

    def test_wildcard_in_action_list(self):
        doc = resource(
            "AWS::IAM::Policy",
            "      PolicyDocument:\n"
            "        Statement:\n"
            "          - Effect: Allow\n"
            "            Action: [s3:GetObject, '*']\n"
            "            Resource: arn:aws:s3:::bucket/*\n",
        )
        self.assertIn("iam-wildcard-action", [f.rule for f in analyse_template(doc)])

    def test_deny_statement_is_not_flagged(self):
        doc = resource(
            "AWS::IAM::Policy",
            "      PolicyDocument:\n"
            "        Statement:\n"
            "          - Effect: Deny\n"
            "            Action: '*'\n"
            "            Resource: '*'\n",
        )
        self.assertEqual(analyse_template(doc), [])

    def test_specific_action_is_clean(self):
        doc = resource(
            "AWS::IAM::Policy",
            "      PolicyDocument:\n"
            "        Statement:\n"
            "          - Effect: Allow\n"
            "            Action: s3:GetObject\n"
            "            Resource: arn:aws:s3:::bucket/key\n",
        )
        self.assertEqual(analyse_template(doc), [])

    def test_principal_wildcard(self):
        doc = resource(
            "AWS::S3::BucketPolicy",
            "      Bucket: b\n"
            "      PolicyDocument:\n"
            "        Statement:\n"
            "          - Effect: Allow\n"
            "            Principal: '*'\n"
            "            Action: s3:GetObject\n"
            "            Resource: arn:aws:s3:::b/*\n",
        )
        self.assertIn("public-principal", [f.rule for f in analyse_template(doc)])

    def test_principal_aws_wildcard_list(self):
        doc = resource(
            "AWS::SQS::QueuePolicy",
            "      Queues: [q]\n"
            "      PolicyDocument:\n"
            "        Statement:\n"
            "          - Effect: Allow\n"
            "            Principal:\n"
            "              AWS: ['*']\n"
            "            Action: sqs:SendMessage\n"
            "            Resource: arn:aws:sqs:us-east-1:123456789012:q\n",
        )
        ids = [f.rule for f in analyse_template(doc)]
        self.assertIn("public-principal", ids)
        self.assertIn("hardcoded-account-id", ids)

    def test_admin_managed_policy(self):
        doc = resource(
            "AWS::IAM::Role",
            "      ManagedPolicyArns:\n"
            "        - arn:aws:iam::aws:policy/AdministratorAccess\n",
        )
        self.assertIn("admin-managed-policy", [f.rule for f in analyse_template(doc)])

    def test_assume_role_service_principal_is_clean(self):
        doc = resource(
            "AWS::IAM::Role",
            "      AssumeRolePolicyDocument:\n"
            "        Statement:\n"
            "          - Effect: Allow\n"
            "            Principal:\n"
            "              Service: lambda.amazonaws.com\n"
            "            Action: sts:AssumeRole\n",
        )
        self.assertEqual(analyse_template(doc), [])


class S3Test(unittest.TestCase):
    def test_public_read_acl(self):
        doc = resource("AWS::S3::Bucket", "      AccessControl: PublicRead\n")
        self.assertIn("public-s3-acl", [f.rule for f in analyse_template(doc)])

    def test_private_acl(self):
        doc = resource("AWS::S3::Bucket", "      AccessControl: Private\n")
        self.assertNotIn("public-s3-acl", [f.rule for f in analyse_template(doc)])

    def test_bucket_without_deletion_policy(self):
        doc = resource("AWS::S3::Bucket", "      BucketName: b\n")
        self.assertIn("missing-deletion-policy", [f.rule for f in analyse_template(doc)])

    def test_bucket_with_retain(self):
        text = template(
            "  R:\n    Type: AWS::S3::Bucket\n    DeletionPolicy: Retain\n    Properties:\n      BucketName: b\n"
        )
        self.assertNotIn("missing-deletion-policy", [f.rule for f in analyse_template(text)])


class IngressTest(unittest.TestCase):
    def test_ssh_open_to_world(self):
        doc = resource(
            "AWS::EC2::SecurityGroup",
            "      GroupDescription: g\n"
            "      SecurityGroupIngress:\n"
            "        - IpProtocol: tcp\n"
            "          FromPort: 22\n"
            "          ToPort: 22\n"
            "          CidrIp: 0.0.0.0/0\n",
        )
        ids = [f.rule for f in analyse_template(doc)]
        self.assertEqual(ids, ["open-ssh-ingress"])

    def test_rdp_port_uses_ssh_rule(self):
        doc = resource(
            "AWS::EC2::SecurityGroupIngress",
            "      IpProtocol: tcp\n      FromPort: 3389\n      ToPort: 3389\n      CidrIp: 0.0.0.0/0\n",
        )
        self.assertEqual([f.rule for f in analyse_template(doc)], ["open-ssh-ingress"])

    def test_other_port_is_medium(self):
        doc = resource(
            "AWS::EC2::SecurityGroupIngress",
            "      IpProtocol: tcp\n      FromPort: 8080\n      ToPort: 8080\n      CidrIp: 0.0.0.0/0\n",
        )
        findings = analyse_template(doc)
        self.assertEqual([f.rule for f in findings], ["open-ingress"])
        self.assertEqual(findings[0].severity, "medium")

    def test_all_protocols_is_ssh(self):
        doc = resource(
            "AWS::EC2::SecurityGroupIngress",
            "      IpProtocol: '-1'\n      CidrIpv6: '::/0'\n",
        )
        self.assertEqual([f.rule for f in analyse_template(doc)], ["open-ssh-ingress"])

    def test_restricted_cidr_is_clean(self):
        doc = resource(
            "AWS::EC2::SecurityGroupIngress",
            "      IpProtocol: tcp\n      FromPort: 22\n      ToPort: 22\n      CidrIp: 10.0.0.0/8\n",
        )
        self.assertEqual(analyse_template(doc), [])

    def test_sg_with_two_entries(self):
        doc = resource(
            "AWS::EC2::SecurityGroup",
            "      GroupDescription: g\n"
            "      SecurityGroupIngress:\n"
            "        - IpProtocol: tcp\n          FromPort: 22\n          ToPort: 22\n          CidrIp: 0.0.0.0/0\n"
            "        - IpProtocol: tcp\n          FromPort: 443\n          ToPort: 443\n          CidrIp: 0.0.0.0/0\n",
        )
        ids = sorted(f.rule for f in analyse_template(doc))
        self.assertEqual(ids, ["open-ingress", "open-ssh-ingress"])


class DatabaseTest(unittest.TestCase):
    def test_public_and_unencrypted_db(self):
        doc = resource(
            "AWS::RDS::DBInstance",
            "      Engine: postgres\n      PubliclyAccessible: true\n      StorageEncrypted: false\n",
        )
        ids = [f.rule for f in analyse_template(doc)]
        self.assertIn("public-db-instance", ids)
        self.assertIn("unencrypted-storage", ids)

    def test_private_encrypted_db(self):
        doc = resource(
            "AWS::RDS::DBInstance",
            "      Engine: postgres\n      PubliclyAccessible: false\n      StorageEncrypted: true\n      BackupRetentionPeriod: 7\n",
        )
        self.assertNotIn("unencrypted-storage", [f.rule for f in analyse_template(doc)])
        self.assertNotIn("public-db-instance", [f.rule for f in analyse_template(doc)])

    def test_backup_retention_zero(self):
        doc = resource(
            "AWS::RDS::DBInstance",
            "      Engine: postgres\n      StorageEncrypted: true\n      BackupRetentionPeriod: 0\n",
        )
        self.assertIn("rds-backup-disabled", [f.rule for f in analyse_template(doc)])

    def test_ebs_unencrypted(self):
        doc = resource("AWS::EC2::Volume", "      Size: 10\n")
        self.assertIn("unencrypted-storage", [f.rule for f in analyse_template(doc)])

    def test_ebs_encrypted(self):
        doc = resource("AWS::EC2::Volume", "      Size: 10\n      Encrypted: true\n")
        self.assertEqual(analyse_template(doc), [])


class SecretTest(unittest.TestCase):
    def test_literal_password_property(self):
        doc = resource("AWS::RDS::DBInstance", "      MasterUserPassword: hunter2\n")
        self.assertIn("hardcoded-secret", [f.rule for f in analyse_template(doc)])

    def test_ref_password_is_not_literal(self):
        doc = resource("AWS::RDS::DBInstance", "      MasterUserPassword: !Ref DbPassword\n")
        self.assertNotIn("hardcoded-secret", [f.rule for f in analyse_template(doc)])

    def test_dynamic_reference_is_not_literal(self):
        doc = resource(
            "AWS::RDS::DBInstance",
            "      MasterUserPassword: '{{resolve:secretsmanager:app/db:SecretString:password}}'\n",
        )
        self.assertNotIn("hardcoded-secret", [f.rule for f in analyse_template(doc)])

    def test_secret_parameter_without_noecho(self):
        findings = analyse_parameters({"DbPassword": {"Type": "String"}})
        self.assertEqual([f.rule for f in findings], ["parameter-secret-noecho"])

    def test_secret_parameter_with_noecho(self):
        findings = analyse_parameters({"DbPassword": {"Type": "String", "NoEcho": True}})
        self.assertEqual(findings, [])

    def test_secret_parameter_literal_default(self):
        findings = analyse_parameters({"ApiToken": {"Type": "String", "NoEcho": True, "Default": "abc"}})
        self.assertEqual([f.rule for f in findings], ["hardcoded-secret"])

    def test_plain_parameter_is_ignored(self):
        findings = analyse_parameters({"VpcCidr": {"Type": "String", "Default": "10.0.0.0/16"}})
        self.assertEqual(findings, [])

    def test_account_id_in_arn(self):
        doc = resource(
            "AWS::SQS::QueuePolicy",
            "      Queues: [q]\n"
            "      PolicyDocument:\n"
            "        Statement:\n"
            "          - Effect: Allow\n"
            "            Action: sqs:SendMessage\n"
            "            Resource: arn:aws:sqs:us-east-1:123456789012:q\n",
        )
        self.assertIn("hardcoded-account-id", [f.rule for f in analyse_template(doc)])

    def test_account_id_substitution_is_clean(self):
        doc = resource(
            "AWS::IAM::Policy",
            "      PolicyDocument:\n"
            "        Statement:\n"
            "          - Effect: Allow\n"
            "            Action: s3:GetObject\n"
            "            Resource: !Sub 'arn:aws:s3:::${AWS::AccountId}-logs/*'\n",
        )
        self.assertNotIn("hardcoded-account-id", [f.rule for f in analyse_template(doc)])


class MiscResourceTest(unittest.TestCase):
    def test_log_group_without_retention(self):
        doc = resource("AWS::Logs::LogGroup", "      LogGroupName: /app\n")
        self.assertIn("log-retention-missing", [f.rule for f in analyse_template(doc)])

    def test_log_group_with_retention(self):
        doc = resource("AWS::Logs::LogGroup", "      LogGroupName: /app\n      RetentionInDays: 30\n")
        self.assertNotIn("log-retention-missing", [f.rule for f in analyse_template(doc)])

    def test_non_template_mapping_is_ignored(self):
        self.assertEqual(analyse_template({"foo": "bar"}), [])
        self.assertEqual(analyse_template([1, 2]), [])

    def test_finding_carries_subject(self):
        doc = resource("AWS::S3::Bucket", "      AccessControl: PublicReadWrite\n")
        findings = analyse_template(doc)
        self.assertEqual(findings[0].subject, "R (AWS::S3::Bucket)")


if __name__ == "__main__":
    unittest.main()
