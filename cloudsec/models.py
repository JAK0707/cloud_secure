from dataclasses import dataclass, asdict

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    resource: str
    source: str
    remediation: str

    def to_dict(self):
        return asdict(self)
