"""진단 결과 출력(터미널)과 리포트 저장(JSON, HTML)."""
from __future__ import annotations

import html
import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

from .models import Finding, Severity
from .util import IS_WINDOWS

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[1;33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_HTML_COLORS = {
    Severity.CRITICAL: "#b91c1c", Severity.HIGH: "#dc2626", Severity.MEDIUM: "#d97706",
    Severity.LOW: "#0891b2", Severity.INFO: "#6b7280",
}
DETAIL_LINES = 8


def _short(items: list[str], limit: int) -> str:
    text = ", ".join(items[:limit])
    return text + (f" 외 {len(items) - limit}건" if len(items) > limit else "")


def counts_line(findings: list[Finding]) -> str:
    counts = Counter(f.severity for f in findings)
    return " · ".join(f"{s.label} {counts[s]}" for s in sorted(Severity, reverse=True))


def print_findings(findings: list[Finding], info: dict, verbose: bool = False, stream=sys.stdout) -> None:
    color = stream.isatty() and not os.environ.get("NO_COLOR")

    def paint(text: str, code: str) -> str:
        return f"{code}{text}\033[0m" if color else text

    print(paint(f"\n━━ mysecurity 진단 결과 — {info['time']} · {info['os']} · {info['model']} ━━",
                "\033[1m"), file=stream)
    print(f"   {counts_line(findings)}", file=stream)
    if not findings:
        print("\n발견된 문제가 없습니다.", file=stream)

    for f in findings:
        print(f"\n{paint(f'[{f.severity.label}]', _COLORS[f.severity])} {f.title}", file=stream)
        print(paint(f"    id: {f.id}", "\033[2m"), file=stream)
        if f.exploited:
            print(paint(f"    실제 악용 CVE: {_short(f.exploited, 10)}", "\033[31m"), file=stream)
        if f.cves:
            print(f"    CVE: {_short(f.cves, 8)}", file=stream)
        lines = f.detail.splitlines()
        shown = lines if verbose else lines[:DETAIL_LINES]
        for line in shown:
            print(f"    {line}", file=stream)
        if len(lines) > len(shown):
            print(paint(f"    … {len(lines) - len(shown)}줄 더 (-v 옵션이나 HTML 리포트에서 전체 보기)", "\033[2m"),
                  file=stream)
        if f.source:
            print(paint(f"    출처: {f.source}", "\033[2m"), file=stream)
        if f.fix:
            kind = "수동 조치" if f.fix.manual else "자동 패치 가능"
            if f.fix.needs_restart:
                kind += ", 재시동 필요"
            print(paint(f"    → 조치: {f.fix.summary} [{kind}]", "\033[32m"), file=stream)


def render_html(findings: list[Finding], info: dict) -> str:
    e = html.escape
    cards = []
    for f in findings:
        parts = [f'<h2><span class="badge" style="background:{_HTML_COLORS[f.severity]}">{f.severity.label}</span>'
                 f'{e(f.title)}</h2><div class="id">{e(f.id)}</div>']
        if f.exploited:
            parts.append('<p class="exploited">실제 악용 CVE: ' + ", ".join(
                f'<a href="https://nvd.nist.gov/vuln/detail/{e(c)}">{e(c)}</a>' for c in f.exploited) + "</p>")
        if f.detail:
            parts.append(f"<pre>{e(f.detail)}</pre>")
        if f.cves:
            links = " ".join(f'<a href="https://nvd.nist.gov/vuln/detail/{e(c)}">{e(c)}</a>' for c in f.cves)
            parts.append(f"<details><summary>CVE {len(f.cves)}건</summary><p class=\"cves\">{links}</p></details>")
        if f.source:
            parts.append(f'<p class="refs">출처: {e(f.source)}</p>')
        if f.references:
            parts.append("<p class=\"refs\">참고: " + " ".join(
                f'<a href="{e(r)}">{e(r)}</a>' for r in f.references if r) + "</p>")
        if f.fix:
            fix = f.fix
            kind = "수동 조치" if fix.manual else "자동 패치 가능"
            body = [f"<b>조치</b> ({kind}{', 재시동 필요' if fix.needs_restart else ''}): {e(fix.summary)}"]
            body += [f"<code>$ {e(c)}</code>" for c in fix.to_dict()["commands"]]
            if fix.note:
                body.append(f"<small>※ {e(fix.note)}</small>")
            parts.append(f'<div class="fix">{"<br>".join(body)}</div>')
        cards.append(f'<section style="border-left-color:{_HTML_COLORS[f.severity]}">{"".join(parts)}</section>')

    return f"""<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><title>mysecurity 진단 리포트 {e(info['time'])}</title>
<style>
body{{font:15px/1.6 -apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo",sans-serif;max-width:980px;margin:32px auto;padding:0 20px;color:#111827;background:#f9fafb}}
h1{{margin:0 0 4px}} .meta{{color:#6b7280;margin:0 0 8px}} .counts{{font-weight:600;margin-bottom:24px}}
section{{background:#fff;border:1px solid #e5e7eb;border-left:5px solid;border-radius:8px;padding:14px 18px;margin:14px 0}}
h2{{font-size:16px;margin:0}} .badge{{color:#fff;border-radius:4px;padding:1px 8px;margin-right:8px;font-size:13px}}
.id{{color:#9ca3af;font-size:12px;font-family:ui-monospace,monospace}}
pre{{background:#f3f4f6;padding:10px;border-radius:6px;white-space:pre-wrap;font-size:13px}}
.exploited{{color:#b91c1c;font-weight:600}} .cves a{{margin-right:6px;font-size:13px}} .refs{{font-size:13px;word-break:break-all}}
.fix{{background:#ecfdf5;border-radius:6px;padding:10px;font-size:14px}} code{{font-family:ui-monospace,monospace;font-size:13px}}
</style></head><body>
<h1>mysecurity 진단 리포트</h1>
<p class="meta">{e(info['time'])} · {e(info['host'])} · {e(info['os'])} ({e(info['build'])}) · {e(info['model'])}</p>
<div class="counts">{e(counts_line(findings))}</div>
{''.join(cards) or '<p>발견된 문제가 없습니다.</p>'}
</body></html>
"""


def save(findings: list[Finding], info: dict, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = info["time"].replace(":", "").replace("-", "")
    json_path = out_dir / f"scan-{stamp}.json"
    html_path = out_dir / f"scan-{stamp}.html"
    json_path.write_text(json.dumps({"info": info, "findings": [f.to_dict() for f in findings]},
                                    ensure_ascii=False, indent=2), encoding="utf-8")
    html_path.write_text(render_html(findings, info), encoding="utf-8")
    return json_path, html_path


def open_file(path: Path) -> None:
    if IS_WINDOWS:
        os.startfile(str(path))  # type: ignore[attr-defined]
    else:
        subprocess.run(["open", str(path)])
