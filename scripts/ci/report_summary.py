"""CI 전용: 가장 최근 점검 리포트(JSON)를 GitHub 실행 화면에 보이게 정리한다.

- 실행 요약 페이지(GITHUB_STEP_SUMMARY)에 결과 표를 쓰고
- 공개 주석(::notice::)으로도 남긴다 (공개 저장소는 로그인 없이 API로 읽을 수 있다)
- 점검 모듈 오류(category=error)가 있으면 실패로 끝낸다
"""
import glob
import json
import os
import sys


def annotate(level: str, title: str, lines: list[str]) -> None:
    message = "%0A".join(line.replace("%", "%25").replace("\r", "").replace("\n", " ") for line in lines)
    print(f"::{level} title={title}::{message}")


def main() -> int:
    home = os.environ.get("MYSECURITY_HOME", "smoke")
    reports = sorted(glob.glob(os.path.join(home, "reports", "*.json")))
    if not reports:
        annotate("error", "점검 리포트 없음", ["scan이 리포트를 만들지 못했습니다."])
        return 1
    report = json.load(open(reports[-1], encoding="utf-8"))
    info, findings = report["info"], report["findings"]

    header = f"{info['os']} ({info['build']}) · {info['model']} · 결과 {len(findings)}건"
    lines = [header] + [f"[{f['severity']}] {f['title']}" + (f" — 출처: {f['source']}" if f.get("source") else "")
                        for f in findings]
    print("\n".join(lines))
    annotate("notice", f"점검 결과 ({info['os']})", lines)

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fp:
            fp.write(f"### 점검 결과 — {header}\n\n| 심각도 | 항목 | 출처 |\n|---|---|---|\n")
            for f in findings:
                fp.write(f"| {f['severity']} | {f['title'].replace('|', '/')} | {f.get('source', '')} |\n")

    errors = [f for f in findings if f["category"] == "error"]
    for f in errors:
        annotate("error", f["title"], [f["detail"]])
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
