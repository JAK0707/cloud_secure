"""Lightweight static checks for Terraform (.tf) files using brace matching + regex."""
import re
from ..models import Finding
from .network import classify_open_ingress

RESOURCE_RE = re.compile(r'resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{')
INGRESS_RE = re.compile(r'\bingress\s*\{')


def _extract_block(text: str, open_idx: int) -> str:
    """Given index of '{', return the body up to the matching '}'."""
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
    return text[open_idx + 1:]


def _strip_comments(text: str) -> str:
    return re.sub(r'(?m)(#|//).*$', '', text)


def _attr(body: str, key: str):
    m = re.search(rf'(?m)^\s*{key}\s*=\s*(.+?)\s*$', body)
    return m.group(1).strip().strip('"') if m else None


def _check_ingress(body, res, source, findings):
    if "0.0.0.0/0" not in body and "::/0" not in body:
        return
    try:
        fp, tp = int(_attr(body, "from_port") or 0), int(_attr(body, "to_port") or 65535)
    except ValueError:
        fp, tp = 0, 65535
    sev, what = classify_open_ingress(fp, tp, _attr(body, "protocol") or "tcp")
    findings.append(Finding(
        "TF001", sev, f"Security group ingress open to the internet: {what}",
        res, source, "Restrict cidr_blocks to trusted ranges."))


def analyze_terraform(text: str, source: str):
    findings = []
    text = _strip_comments(text)
    for m in RESOURCE_RE.finditer(text):
        rtype, rname = m.group(1), m.group(2)
        res = f"{rtype}.{rname}"
        body = _extract_block(text, m.end() - 1)

        if rtype == "aws_security_group":
            for im in INGRESS_RE.finditer(body):
                _check_ingress(_extract_block(body, im.end() - 1), res, source, findings)
        elif rtype == "aws_security_group_rule" and _attr(body, "type") == "ingress":
            _check_ingress(body, res, source, findings)

        elif rtype in ("aws_s3_bucket", "aws_s3_bucket_acl"):
            acl = _attr(body, "acl")
            if acl in ("public-read", "public-read-write", "authenticated-read"):
                findings.append(Finding(
                    "TF002", "HIGH", f"S3 bucket ACL set to '{acl}'", res, source,
                    "Use acl = \"private\" and enable aws_s3_bucket_public_access_block."))

        elif rtype == "aws_s3_bucket_public_access_block":
            for k in ("block_public_acls", "block_public_policy",
                      "ignore_public_acls", "restrict_public_buckets"):
                if _attr(body, k) == "false":
                    findings.append(Finding(
                        "TF003", "HIGH", f"S3 public access block: {k} = false", res, source,
                        f"Set {k} = true."))

        elif rtype in ("aws_db_instance", "aws_rds_cluster"):
            if _attr(body, "publicly_accessible") == "true":
                findings.append(Finding(
                    "TF004", "HIGH", "Database is publicly accessible", res, source,
                    "Set publicly_accessible = false and place in private subnets."))
            if _attr(body, "storage_encrypted") != "true":
                findings.append(Finding(
                    "TF005", "MEDIUM", "Database storage encryption not enabled", res, source,
                    "Set storage_encrypted = true (optionally with a KMS key)."))

        elif rtype == "aws_ebs_volume" and _attr(body, "encrypted") != "true":
            findings.append(Finding(
                "TF006", "MEDIUM", "EBS volume not encrypted", res, source,
                "Set encrypted = true."))

        elif rtype == "aws_cloudtrail" and _attr(body, "enable_log_file_validation") != "true":
            findings.append(Finding(
                "TF007", "LOW", "CloudTrail log file validation disabled", res, source,
                "Set enable_log_file_validation = true."))
    return findings
