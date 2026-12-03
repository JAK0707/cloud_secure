import argparse
import sys
from . import __version__, scanner, report
from .models import SEVERITIES, severity_rank


def main(argv=None):
    p = argparse.ArgumentParser(prog="cloudsec", description="Offline AWS misconfiguration scanner")
    p.add_argument("--version", action="version", version=__version__)
    p.add_argument("path", help="file or directory to scan")
    p.add_argument("-f", "--format", choices=["text", "json"], default="text")
    p.add_argument("--min-severity", choices=SEVERITIES, default="LOW",
                   help="hide findings below this severity")
    p.add_argument("--fail-on", choices=SEVERITIES, default="HIGH",
                   help="exit code 1 if any finding is at/above this severity (for CI)")
    a = p.parse_args(argv)

    findings = [f for f in scanner.scan_path(a.path)
                if severity_rank(f.severity) >= severity_rank(a.min_severity)]
    print(report.as_json(findings) if a.format == "json" else report.as_text(findings))
    failed = any(severity_rank(f.severity) >= severity_rank(a.fail_on) for f in findings)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
