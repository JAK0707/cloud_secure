"""Detect hard-coded credentials in any text file."""
import re
from ..models import Finding

PATTERNS = [
    ("SEC001", "CRITICAL", "Hard-coded AWS access key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SEC002", "CRITICAL", "Hard-coded AWS secret access key",
     re.compile(r'(?i)aws_?secret_?access_?key["\']?\s*[:=]\s*["\']?[A-Za-z0-9/+=]{40}\b')),
    ("SEC003", "HIGH", "Private key material in file",
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("SEC004", "HIGH", "Hard-coded password",
     re.compile(r'(?i)\bpassword\s*=\s*"(?!var\.|\$\{)[^"\s]{4,}"')),
]


def analyze_secrets(text: str, source: str):
    findings = []
    for line_no, line in enumerate(text.splitlines(), 1):
        for rid, sev, title, rx in PATTERNS:
            if rx.search(line):
                findings.append(Finding(
                    rid, sev, title, f"line {line_no}", source,
                    "Remove the secret, rotate it, and use a secrets manager or environment variables."))
    return findings
