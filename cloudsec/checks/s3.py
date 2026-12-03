"""S3 bucket checks. Input: {"Buckets": [{Name, PublicAccessBlock, Encryption, Versioning, Logging}]}"""
from ..models import Finding

PAB_KEYS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]


def analyze_buckets(doc: dict, source: str):
    findings = []
    for b in doc.get("Buckets", []):
        name = b.get("Name", "unknown")
        pab = b.get("PublicAccessBlock") or {}
        missing = [k for k in PAB_KEYS if not pab.get(k)]
        if missing:
            findings.append(Finding(
                "S3001", "HIGH", f"Public access block not fully enabled (missing: {', '.join(missing)})",
                name, source, "Enable all four S3 Block Public Access settings."))
        if not b.get("Encryption"):
            findings.append(Finding(
                "S3002", "MEDIUM", "Default encryption not enabled",
                name, source, "Enable SSE-S3 or SSE-KMS default encryption."))
        if b.get("Versioning") != "Enabled":
            findings.append(Finding(
                "S3003", "LOW", "Versioning not enabled",
                name, source, "Enable versioning to protect against deletion/overwrite."))
        if not b.get("Logging"):
            findings.append(Finding(
                "S3004", "LOW", "Server access logging disabled",
                name, source, "Enable access logging or CloudTrail data events."))
    return findings
