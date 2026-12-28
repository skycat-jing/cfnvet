import contextlib
import io
import json
import os
import tempfile
import unittest

from cfnvet.cli import main
from cfnvet.rules import RULE_IDS

TEMPLATE_YAML = """AWSTemplateFormatVersion: "2010-09-09"
Resources:
  Bucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
  Logs:
    Type: AWS::Logs::LogGroup
    Properties:
      LogGroupName: /app
"""

TEMPLATE_JSON = json.dumps(
    {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Volume": {
                "Type": "AWS::EC2::Volume",
                "Properties": {"Size": 10},
            }
        },
    }
)


def run_cli(args):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text)
        return path

    def test_yaml_template(self):
        self.write("template.yaml", TEMPLATE_YAML)
        code, out, _ = run_cli([self.tmp.name])
        self.assertEqual(code, 1)
        self.assertIn("summary: 1 high, 0 medium, 2 low", out)
        self.assertIn("public-s3-acl", out)

    def test_json_template(self):
        self.write("template.json", TEMPLATE_JSON)
        code, out, _ = run_cli([self.tmp.name, "--fail-on", "medium"])
        self.assertEqual(code, 1)
        self.assertIn("unencrypted-storage", out)

    def test_json_format(self):
        self.write("template.yaml", TEMPLATE_YAML)
        _, out, _ = run_cli([self.tmp.name, "--format", "json"])
        data = json.loads(out)
        self.assertEqual(data["templates_scanned"], 1)
        self.assertEqual(data["summary"]["high"], 1)
        self.assertEqual(data["findings"][0]["source"], "template.yaml")

    def test_clean_template(self):
        self.write(
            "clean.yaml",
            "Resources:\n  R:\n    Type: AWS::Logs::LogGroup\n    Properties:\n      RetentionInDays: 7\n",
        )
        code, out, _ = run_cli([self.tmp.name])
        self.assertEqual(code, 0)
        self.assertIn("no findings", out)

    def test_list_rules(self):
        code, out, _ = run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertEqual(len([l for l in out.splitlines() if l.strip()]), len(RULE_IDS))

    def test_bad_json_is_reported(self):
        self.write("broken.json", "{not json")
        code, _, err = run_cli([self.tmp.name])
        self.assertEqual(code, 2)
        self.assertIn("broken.json", err)

    def test_non_template_yaml_is_skipped(self):
        self.write("values.yaml", "replicaCount: 3\n")
        code, _, err = run_cli([self.tmp.name])
        self.assertEqual(code, 2)
        self.assertIn("no CloudFormation templates", err)

    def test_default_target_is_current_directory(self):
        self.write("template.yaml", TEMPLATE_YAML)
        cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, cwd)
        code, out, _ = run_cli(["--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("summary:", out)

    def test_json_content_in_yaml_file(self):
        # A .yaml file that starts with "{" is read as JSON.
        self.write("template.yaml", TEMPLATE_JSON)
        code, out, _ = run_cli([self.tmp.name, "--fail-on", "never"])
        self.assertEqual(code, 0)
        self.assertIn("unencrypted-storage", out)


if __name__ == "__main__":
    unittest.main()
