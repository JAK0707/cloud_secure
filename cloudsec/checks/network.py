"""Security group checks (format of `aws ec2 describe-security-groups`)."""
from ..models import Finding

SENSITIVE = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
             1433: "MSSQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}


def classify_open_ingress(from_port, to_port, protocol):
    """Return (severity, description) for a world-open ingress rule."""
    if str(protocol) == "-1" or (from_port in (0, None) and to_port in (65535, None)):
        return "CRITICAL", "all ports/protocols"
    hits = [f"{n} ({p})" for p, n in SENSITIVE.items() if from_port <= p <= to_port]
    if hits:
        return "HIGH", ", ".join(hits)
    return "MEDIUM", f"port range {from_port}-{to_port}"


def analyze_security_groups(doc: dict, source: str):
    findings = []
    for sg in doc.get("SecurityGroups", []):
        sgid = sg.get("GroupId", sg.get("GroupName", "unknown"))
        for perm in sg.get("IpPermissions", []):
            cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
            cidrs += [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
            if not any(c in ("0.0.0.0/0", "::/0") for c in cidrs):
                continue
            sev, what = classify_open_ingress(
                perm.get("FromPort", 0), perm.get("ToPort", 65535), perm.get("IpProtocol", "-1"))
            findings.append(Finding(
                "NET001", sev, f"Security group open to the internet: {what}",
                sgid, source, "Restrict the source CIDR to trusted IPs or use a bastion/VPN/SSM."))
    return findings
