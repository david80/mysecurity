"""OSV.dev(오픈소스 취약점 DB) API 클라이언트."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from typing import Callable

from .models import Severity
from .util import http_json

API = "https://api.osv.dev/v1"
BATCH_SIZE = 1000


def query_batch(queries: list[dict]) -> list[list[str]]:
    """[{"package": {"name", "ecosystem"}, "version"}] → 쿼리별 취약점 ID 목록."""
    results: list[list[str]] = []
    for start in range(0, len(queries), BATCH_SIZE):
        chunk = queries[start:start + BATCH_SIZE]
        resp = http_json(f"{API}/querybatch", {"queries": chunk}, timeout=60)
        for query, result in zip(chunk, resp.get("results", [])):
            ids = [v["id"] for v in result.get("vulns", [])]
            token = result.get("next_page_token")
            while token:
                more = http_json(f"{API}/query", {**query, "page_token": token}, timeout=60)
                ids += [v["id"] for v in more.get("vulns", [])]
                token = more.get("next_page_token")
            results.append(ids)
    return results


def fetch_vulns(ids: list[str], workers: int = 8) -> dict[str, dict]:
    def get(vuln_id: str):
        try:
            return vuln_id, http_json(f"{API}/vulns/{vuln_id}")
        except Exception:
            return vuln_id, None

    with ThreadPoolExecutor(workers) as pool:
        return {i: v for i, v in pool.map(get, sorted(set(ids))) if v}


def _roundup(value: float) -> float:
    # CVSS v3.1 명세의 Roundup 함수
    n = round(value * 100000)
    return n / 100000.0 if n % 10000 == 0 else (n // 10000 + 1) / 10.0


def cvss3_score(vector: str) -> float | None:
    """CVSS:3.x 벡터 문자열에서 기본 점수를 계산한다."""
    weights = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
        "AC": {"L": 0.77, "H": 0.44},
        "UI": {"N": 0.85, "R": 0.62},
        "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
    }
    try:
        m = dict(part.split(":", 1) for part in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        cia = weights["CIA"]
        iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
        if changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        exploitability = 8.22 * weights["AV"][m["AV"]] * weights["AC"][m["AC"]] * pr * weights["UI"][m["UI"]]
    except (KeyError, ValueError):
        return None
    if impact <= 0:
        return 0.0
    return _roundup(min((1.08 if changed else 1.0) * (impact + exploitability), 10))


def _from_score(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else Severity.INFO


def severity_of(vuln: dict) -> Severity:
    db = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(db, str) and db:
        return Severity.parse(db)
    for sev in vuln.get("severity", []):
        if sev.get("type") == "CVSS_V3":
            score = cvss3_score(sev.get("score", ""))
            if score is not None:
                return _from_score(score)
    for affected in vuln.get("affected", []):
        for key in ("ecosystem_specific", "database_specific"):
            value = (affected.get(key) or {}).get("severity")
            if isinstance(value, str) and value:
                return Severity.parse(value)
    return Severity.MEDIUM


def cve_ids(vuln: dict) -> list[str]:
    names = [vuln.get("id", ""), *vuln.get("aliases", [])]
    return sorted({n for n in names if n.startswith("CVE-")})


def fixed_versions(vuln: dict, ecosystem: str, name: str,
                   normalize: Callable[[str], str] = str.lower) -> list[str]:
    out = []
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem") != ecosystem or normalize(pkg.get("name", "")) != normalize(name):
            continue
        for rng in affected.get("ranges", []):
            if rng.get("type") == "GIT":
                continue
            out += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return out
