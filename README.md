# CloudSec Auditor

An offline **AWS misconfiguration scanner** written in pure Python (standard library only).
It statically analyses IAM policies, security groups, S3 settings and Terraform code to catch
common cloud security mistakes **before** they reach production, and works as a CI gate.

> Educational project. The `examples/` folder is intentionally insecure. The AWS key in it is the
> official AWS documentation example and is not a real credential.

## What it detects
| Area | Rule IDs | Examples |
|------|----------|----------|
| IAM / resource policies | IAM001-006 | `Action:*` on `Resource:*`, service-wide wildcards (`iam:*`), `NotAction`, open `PassRole`, `Principal:*` without conditions |
| Network | NET001 | Security groups open to `0.0.0.0/0` on SSH/RDP/DB ports or all ports |
| S3 | S3001-004 | Block Public Access off, no default encryption, no versioning, no logging |
| Terraform | TF001-007 | World-open ingress, public-read ACL, public RDS, unencrypted RDS/EBS, CloudTrail validation off |
| Secrets | SEC001-004 | Hard-coded AWS keys, private keys, plaintext passwords |

## Quick start
```bash
python -m cloudsec examples                       # scan a folder
python -m cloudsec examples/main.tf -f json       # JSON output
python -m cloudsec . --min-severity HIGH --fail-on CRITICAL   # CI usage (exit code 1 on failure)
```

## Input formats
- IAM policy documents (standard JSON with `Statement`)
- Output of `aws ec2 describe-security-groups > sg.json`
- S3 inventory JSON (see `examples/s3_inventory.json`); generate from a live account with the optional
  read-only `scripts/collect_aws.py` (needs `boto3`)
- Terraform `.tf` files

## Tests
```bash
python -m unittest discover tests -v
```

## Architecture
```
cloudsec/
  scanner.py        # file discovery + dispatch
  checks/           # iam, network, s3, terraform, secrets rule modules
  report.py         # text / JSON output
  cli.py            # argparse CLI with --fail-on exit codes
examples/           # intentionally insecure sample inputs
scripts/collect_aws.py   # optional boto3 collector
.github/workflows/ci.yml # GitHub Actions
```

## Limitations
The Terraform checks use lightweight parsing (not a full HCL parser), so variables, modules and
dynamic blocks are not resolved. Use it as a learning tool or first-pass linter alongside tools like
Checkov, tfsec or AWS Config.

## Ideas for extension
- Add rules (CloudTrail, KMS rotation, IMDSv2, Lambda public URLs)
- CloudFormation / Kubernetes YAML support, SARIF output for GitHub code scanning
- Azure and GCP rule sets

## License
MIT
