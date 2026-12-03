import json
from collections import Counter
from .models import SEVERITIES, severity_rank


def sorted_findings(findings):
    return sorted(findings, key=lambda f: (-severity_rank(f.severity), f.source, f.resource))


def as_text(findings):
    if not findings:
        return "No findings. \u2705"
    lines = []
    for f in sorted_findings(findings):
        lines.append(f"[{f.severity:8}] {f.rule_id}  {f.title}\n"
                     f"           resource: {f.resource}\n"
                     f"           file:     {f.source}\n"
                     f"           fix:      {f.remediation}\n")
    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITIES) if counts[s])
    lines.append(f"Total: {len(findings)} findings ({summary})")
    return "\n".join(lines)


def as_json(findings):
    return json.dumps([f.to_dict() for f in sorted_findings(findings)], indent=2)
