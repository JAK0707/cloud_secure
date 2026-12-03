import os
import unittest
from cloudsec import scanner
from cloudsec.checks import iam, network, terraform

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def ids(findings):
    return {f.rule_id for f in findings}


class IamTests(unittest.TestCase):
    def test_admin_policy_is_critical(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        f = iam.analyze_policy(doc, "x")
        self.assertEqual(f[0].rule_id, "IAM001")
        self.assertEqual(f[0].severity, "CRITICAL")

    def test_least_privilege_is_clean(self):
        doc = {"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"],
                              "Resource": "arn:aws:s3:::b/*"}]}
        self.assertEqual(iam.analyze_policy(doc, "x"), [])

    def test_deny_statements_ignored(self):
        doc = {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
        self.assertEqual(iam.analyze_policy(doc, "x"), [])


class NetworkTests(unittest.TestCase):
    def test_ssh_open_to_world_is_high(self):
        doc = {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}
        f = network.analyze_security_groups(doc, "x")
        self.assertEqual(f[0].severity, "HIGH")

    def test_private_cidr_ok(self):
        doc = {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}]}
        self.assertEqual(network.analyze_security_groups(doc, "x"), [])


class TerraformTests(unittest.TestCase):
    def test_example_terraform(self):
        with open(os.path.join(EX, "main.tf")) as f:
            found = ids(terraform.analyze_terraform(f.read(), "main.tf"))
        self.assertTrue({"TF001", "TF002", "TF004", "TF005", "TF006"} <= found)

    def test_secure_resource_clean(self):
        tf = 'resource "aws_ebs_volume" "v" {\n encrypted = true\n}\n'
        self.assertEqual(terraform.analyze_terraform(tf, "x"), [])


class EndToEnd(unittest.TestCase):
    def test_scan_examples_directory(self):
        found = ids(scanner.scan_path(EX))
        for rule in ("IAM001", "NET001", "S3001", "TF001", "SEC001", "SEC004"):
            self.assertIn(rule, found)


if __name__ == "__main__":
    unittest.main()
