"""CISA KEV(Known Exploited Vulnerabilities): 미국 사이버보안·기반시설보안청(CISA)이 공식 확인한
실제 악용 취약점 목록. 모든 점검 결과의 CVE를 이 목록과 대조해 '실제 악용' 여부를 판단한다."""
from __future__ import annotations

import functools

from .models import Finding, Severity
from .util import http_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SOURCE = "CISA KEV"


@functools.lru_cache(maxsize=1)
def catalog() -> frozenset[str]:
    """KEV에 등재된 CVE ID 집합. 실패하면 예외를 던진다(실패는 캐시하지 않음)."""
    data = http_json(KEV_URL, timeout=60)
    return frozenset(v["cveID"] for v in data.get("vulnerabilities", []))


def known() -> frozenset[str]:
    """KEV 목록. 받지 못하면 빈 집합 (annotate가 따로 오류를 보고한다)."""
    try:
        return catalog()
    except Exception:
        return frozenset()


def annotate(findings: list[Finding]) -> Finding | None:
    """KEV에 있는 CVE를 '실제 악용'으로 표시하고 심각도를 '긴급'으로 올린다. 실패하면 안내 항목을 돌려준다."""
    try:
        listed = catalog()
    except Exception as e:
        return Finding(id="error.kev", category="error", severity=Severity.INFO,
                       title="CISA KEV(실제 악용 취약점 목록)를 받지 못해 실제 악용 여부를 교차 확인하지 못했습니다",
                       detail=f"{type(e).__name__}: {e}", source=SOURCE)
    for f in findings:
        hits = set(f.cves) & listed
        if not hits:
            continue
        f.exploited = sorted(set(f.exploited) | hits)
        f.severity = max(f.severity, Severity.CRITICAL)
        if SOURCE not in f.source:
            f.source = f"{f.source}, {SOURCE}" if f.source else SOURCE
    return None
