"""IAM / resource policy checks (policy documents in standard AWS JSON)."""
from ..models import Finding


def _as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def analyze_policy(doc: dict, source: str, name: str = "policy"):
    findings = []
    for i, st in enumerate(_as_list(doc.get("Statement"))):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        res = f"{name}/Statement[{i}]"
        actions = _as_list(st.get("Action"))
        resources = _as_list(st.get("Resource"))
        star_action = "*" in actions
        star_resource = "*" in resources

        if star_action and star_resource:
            findings.append(Finding(
                "IAM001", "CRITICAL", "Full administrator access (Action * on Resource *)",
                res, source, "Grant only the specific actions and resources required (least privilege)."))
        elif star_action:
            findings.append(Finding(
                "IAM002", "HIGH", "Wildcard action '*' allowed",
                res, source, "Replace '*' with an explicit list of required actions."))
        for a in actions:
            if isinstance(a, str) and a.endswith(":*") and a != "*":
                sev = "HIGH" if a.lower() in ("iam:*", "sts:*", "kms:*") else "MEDIUM"
                findings.append(Finding(
                    "IAM003", sev, f"Service-wide wildcard action '{a}'",
                    res, source, "Limit to the specific API calls needed."))
        if st.get("NotAction"):
            findings.append(Finding(
                "IAM004", "MEDIUM", "Allow with NotAction grants everything except the listed actions",
                res, source, "Use an explicit Action list instead of NotAction."))
        if star_resource and not star_action and any(
                isinstance(a, str) and a.lower() == "iam:passrole" for a in actions):
            findings.append(Finding(
                "IAM005", "HIGH", "iam:PassRole allowed on all resources (privilege escalation risk)",
                res, source, "Restrict PassRole to specific role ARNs."))
        principal = st.get("Principal")
        public = principal == "*" or (isinstance(principal, dict) and "*" in _as_list(principal.get("AWS")))
        if public and not st.get("Condition"):
            findings.append(Finding(
                "IAM006", "HIGH", "Policy allows any principal (*) without conditions",
                res, source, "Specify trusted principals or add restrictive Conditions."))
    return findings
