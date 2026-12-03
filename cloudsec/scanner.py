"""Walks paths, detects file types and dispatches to checks."""
import json
import os
from .checks import iam, network, s3, terraform, secrets

SKIP_DIRS = {".git", ".terraform", "node_modules", "__pycache__", ".venv"}
TEXT_EXT = {".json", ".tf", ".tfvars", ".yaml", ".yml", ".env", ".txt", ".py", ".sh", ".cfg", ".ini"}


def scan_json(doc, path):
    findings = []
    if isinstance(doc, dict):
        if "Statement" in doc:
            findings += iam.analyze_policy(doc, path, os.path.basename(path))
        if "PolicyDocument" in doc and isinstance(doc["PolicyDocument"], dict):
            findings += iam.analyze_policy(doc["PolicyDocument"], path, doc.get("PolicyName", "policy"))
        if "SecurityGroups" in doc:
            findings += network.analyze_security_groups(doc, path)
        if "Buckets" in doc:
            findings += s3.analyze_buckets(doc, path)
    return findings


def scan_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError:
        return []
    findings = []
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        try:
            findings += scan_json(json.loads(text), path)
        except json.JSONDecodeError:
            pass
    elif ext == ".tf":
        findings += terraform.analyze_terraform(text, path)
    findings += secrets.analyze_secrets(text, path)
    return findings


def scan_path(target):
    if os.path.isfile(target):
        return scan_file(target)
    findings = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in sorted(files):
            if os.path.splitext(fn)[1].lower() in TEXT_EXT:
                findings += scan_file(os.path.join(root, fn))
    return findings
