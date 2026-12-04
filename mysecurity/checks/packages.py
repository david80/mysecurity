"""Python(pip)·npm 전역 패키지의 알려진 취약점(CVE)을 OSV.dev로 조회."""
from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass
from typing import Callable

from .. import osv
from ..models import Finding, Fix, Severity
from ..system import default_pythons
from ..util import IS_WINDOWS, run, version_key

_MANAGED_PROBE = ("import os,sys,sysconfig;"
                  "print(sys.prefix==sys.base_prefix and "
                  "os.path.exists(os.path.join(sysconfig.get_path('stdlib'),'EXTERNALLY-MANAGED')))")


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class Source:
    ecosystem: str  # OSV 생태계 이름: "PyPI" | "npm"
    label: str
    packages: list[tuple[str, str]]
    install: Callable[[str, str], list[str]]  # (패키지, 최소 버전) → 업그레이드 명령
    managed: bool = False  # 시스템/Homebrew가 관리해 pip로 설치할 수 없음 (PEP 668)
    admin: bool = False  # 업그레이드에 관리자 권한이 필요함

    def normalize(self, name: str) -> str:
        return pep503(name) if self.ecosystem == "PyPI" else name


def python_source(python: str) -> Source:
    r = run([python, "-m", "pip", "list", "--format=json", "--disable-pip-version-check"], timeout=180)
    if not r.ok:
        raise RuntimeError(f"pip list 실패: {r.err.strip()[:200]}")
    packages = [(p["name"], p["version"]) for p in json.loads(r.out)]
    managed = run([python, "-c", _MANAGED_PROBE]).out.strip() == "True"
    return Source("PyPI", f"Python {python}", packages,
                  lambda name, ver: [python, "-m", "pip", "install", "--upgrade", f"{name}>={ver}"],
                  managed)


def npm_source() -> Source | None:
    # Windows의 npm은 npm.cmd 배치 파일이라 전체 경로로 실행해야 한다
    npm = shutil.which("npm")
    if not npm:
        return None
    r = run([npm, "ls", "-g", "--json", "--depth=0"], timeout=120)
    try:
        deps = json.loads(r.out).get("dependencies") or {}
    except json.JSONDecodeError:
        return None
    packages = [(name, d["version"]) for name, d in deps.items() if d.get("version")]
    prefix = run([npm, "prefix", "-g"]).out.strip()
    modules = os.path.join(prefix, "node_modules") if IS_WINDOWS else os.path.join(prefix, "lib", "node_modules")
    admin = os.path.isdir(modules) and not os.access(modules, os.W_OK)
    return Source("npm", "npm 전역 패키지", packages,
                  lambda name, ver: ["npm", "install", "-g", f"{name}@>={ver}"], admin=admin)


def summarize(source: Source, name: str, version: str, vulns: list[dict]):
    """별칭(alias)이 겹치는 취약점을 하나로 합치고, 모두 해결되는 최소 버전을 계산한다.

    반환: (중복 제거된 취약점 목록, 업그레이드 목표 버전 또는 None, 수정 버전이 없는 취약점 ID 목록)
    """
    unique, seen = [], set()
    # GHSA가 심각도 정보를 가장 잘 채워 두므로 먼저 본다
    for v in sorted(vulns, key=lambda v: (not v["id"].startswith("GHSA"), v["id"])):
        keys = {v["id"], *v.get("aliases", [])}
        if not keys & seen:
            unique.append(v)
        seen |= keys

    current = version_key(version)
    target, unfixed = None, []
    for v in unique:
        fixes = [f for f in osv.fixed_versions(v, source.ecosystem, name, source.normalize)
                 if version_key(f) > current]
        if not fixes:
            unfixed.append(v["id"])
            continue
        best = min(fixes, key=version_key)
        if target is None or version_key(best) > version_key(target):
            target = best
    return unique, target, unfixed


ADVISORY_DATABASES = {"GHSA": "GitHub Advisory Database", "PYSEC": "PyPA Advisory Database"}


def advisory_source(vulns: list[dict]) -> str:
    """OSV는 여러 공식 권고 DB를 모아 주는 곳이므로, 원래 권고를 낸 곳을 함께 표시한다."""
    origins = sorted({ADVISORY_DATABASES.get(v["id"].split("-")[0], v["id"].split("-")[0]) for v in vulns})
    return f"OSV.dev ({', '.join(origins)})"


def package_finding(source: Source, name: str, version: str, vulns: list[dict]) -> Finding:
    unique, target, unfixed = summarize(source, name, version, vulns)
    lines = [f"위치: {source.label}"]
    for v in unique:
        summary = v.get("summary") or (v.get("details") or "").strip().split("\n")[0][:120]
        lines.append(f"- {v['id']} [{osv.severity_of(v).label}] {summary}")

    fix = None
    if target and source.managed:
        fix = Fix(summary=f"{name}을(를) {target} 이상으로 업데이트", manual=True,
                  note="이 파이썬은 Homebrew 등이 관리하므로(PEP 668) pip로 직접 설치할 수 없습니다. "
                       "brew upgrade 또는 가상환경(venv)을 사용하세요.")
    elif target:
        note = "의존성 충돌이 생길 수 있으니 업그레이드 후 관련 프로젝트를 테스트하세요."
        if unfixed:
            note += f" 다음 취약점은 아직 수정 버전이 없습니다: {', '.join(unfixed)}"
        fix = Fix(summary=f"{name} {version} → {target} 이상으로 업그레이드",
                  commands=[source.install(name, target)], note=note, admin=source.admin)
    else:
        lines.append("아직 수정된 버전이 없습니다. 사용하지 않는다면 제거를 고려하세요.")

    eco = "pypi" if source.ecosystem == "PyPI" else "npm"
    return Finding(
        id=f"pkg.{eco}.{source.normalize(name)}", category="package",
        severity=max(osv.severity_of(v) for v in unique),
        title=f"{name} {version}: 알려진 취약점 {len(unique)}건"
              + (f" ({target} 이상에서 수정)" if target else " (수정 버전 없음)"),
        detail="\n".join(lines),
        cves=sorted({c for v in unique for c in osv.cve_ids(v)}),
        references=[f"https://osv.dev/vulnerability/{v['id']}" for v in unique],
        fix=fix, source=advisory_source(unique),
    )


def check(pythons: list[str] | None = None, **_) -> list[Finding]:
    pythons = pythons or default_pythons()
    sources, findings = [], []
    for python in dict.fromkeys(pythons):
        try:
            sources.append(python_source(python))
        except Exception as e:
            findings.append(Finding(id="error.python", category="error", severity=Severity.INFO,
                                    title=f"Python 패키지 목록을 읽지 못했습니다: {python}", detail=str(e)))
    npm = npm_source()
    if npm:
        sources.append(npm)

    queries = [{"package": {"name": n, "ecosystem": s.ecosystem}, "version": v}
               for s in sources for n, v in s.packages]
    if not queries:
        return findings
    results = iter(osv.query_batch(queries))
    pending = [(s, n, v, next(results)) for s in sources for n, v in s.packages]
    details = osv.fetch_vulns([i for *_, ids in pending for i in ids])
    for source, name, version, ids in pending:
        if ids:
            findings.append(package_finding(source, name, version, [details.get(i, {"id": i}) for i in ids]))
    return findings
