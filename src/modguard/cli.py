"""modguard CLI: audit module ZIPs before flashing them."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from . import __version__
from .audit import SEVERITIES, audit, conflicts

ICON = {"info": "·", "low": "○", "medium": "▲", "high": "◆", "critical": "✖"}


def _print_report(rep):
    m = rep.module
    title = m.get("name") or rep.archive
    print(f"\n{title}  [{m.get('id', '?')} {m.get('version', '')}]")
    print(f"  score {rep.score}/100  grade {rep.grade}  worst {rep.worst}"
          f"  files {rep.files}  overlay {len(rep.overlay_paths)}"
          f"  binaries {len(rep.binaries)}")
    print(f"  sha256 {rep.sha256[:16]}…")
    if not rep.findings:
        print("  ✓ no findings")
    for f in rep.findings:
        loc = f" {f.path}" + (f":{f.line}" if f.line else "")
        print(f"  {ICON[f.severity]} {f.severity.upper():8s} {f.rule}{loc}")
        print(f"      {f.message}")
        if f.excerpt:
            print(f"      | {f.excerpt}")


def _markdown(reports, conf):
    lines = ["# modguard report", ""]
    for rep in reports:
        m = rep.module
        lines += [f"## {m.get('name') or rep.archive}",
                  f"- id: `{m.get('id', '?')}` version: {m.get('version', '?')}",
                  f"- score: **{rep.score}/100 ({rep.grade})**, worst: {rep.worst}",
                  f"- sha256: `{rep.sha256}`", ""]
        if rep.findings:
            lines += ["| severity | rule | location | finding |",
                      "|---|---|---|---|"]
            for f in rep.findings:
                loc = f.path + (f":{f.line}" if f.line else "")
                lines.append(f"| {f.severity} | {f.rule} | {loc} | {f.message} |")
            lines.append("")
    if conf:
        lines += ["## Cross-module conflicts", ""]
        lines += [f"- **{f.severity}** {f.rule}: {f.message}" for f in conf]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="modguard",
        description="Static safety audit of Magisk/KernelSU/APatch module "
                    "ZIPs. Read-only: nothing is extracted or executed.")
    ap.add_argument("archives", nargs="+", help="module .zip file(s); "
                    "pass several to also check cross-module conflicts")
    ap.add_argument("--json", action="store_true", help="JSON output")
    ap.add_argument("--md", metavar="FILE", help="also write a Markdown report")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="critical",
                    help="exit 1 if any finding is at least this severe "
                         "(default: critical)")
    ap.add_argument("--version", action="version",
                    version=f"modguard {__version__}")
    args = ap.parse_args(argv)

    reports = []
    for path in args.archives:
        try:
            reports.append(audit(path))
        except FileNotFoundError:
            print(f"modguard: no such file: {path}", file=sys.stderr)
            return 2
    conf = conflicts(reports) if len(reports) > 1 else []

    if args.json:
        print(json.dumps({"reports": [r.to_dict() for r in reports],
                          "conflicts": [asdict(f) for f in conf]},
                         ensure_ascii=False, indent=2))
    else:
        for rep in reports:
            _print_report(rep)
        if conf:
            print("\nCross-module conflicts:")
            for f in conf:
                print(f"  {ICON[f.severity]} {f.severity.upper():8s} "
                      f"{f.rule}: {f.message}")
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(_markdown(reports, conf))

    threshold = SEVERITIES.index(args.fail_on)
    worst = max([SEVERITIES.index(r.worst) for r in reports] +
                [SEVERITIES.index(f.severity) for f in conf], default=0)
    return 1 if worst >= threshold else 0


if __name__ == "__main__":
    raise SystemExit(main())
