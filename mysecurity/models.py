"""진단 결과(Finding)와 패치 방법(Fix) 정의."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import List

from .util import format_command

Command = List[str]


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> "Severity":
        key = value.strip().upper()
        key = {"MODERATE": "MEDIUM", "IMPORTANT": "HIGH"}.get(key, key)
        return cls.__members__.get(key, cls.MEDIUM)

    @property
    def label(self) -> str:
        return {4: "긴급", 3: "높음", 2: "중간", 1: "낮음", 0: "정보"}[int(self)]


@dataclass
class Fix:
    summary: str
    commands: list[Command] = field(default_factory=list)
    undo: list[Command] = field(default_factory=list)
    # 관리자 권한 필요 여부. 명령에 sudo를 직접 넣지 않고 실행기(runner)가 OS별 방식으로 올린다
    admin: bool = False
    # True면 자동으로 고칠 수 없고 안내(설정 화면 열기 등)만 한다
    manual: bool = False
    needs_restart: bool = False
    # False면 한 명령이 실패해도 나머지를 계속 실행한다 (앱 여러 개 업데이트 등)
    stop_on_error: bool = True
    note: str = ""

    def to_dict(self) -> dict:
        return {
            "summary": self.summary,
            "commands": [format_command(c) for c in self.commands],
            "admin": self.admin,
            "undo": [format_command(c) for c in self.undo],
            "manual": self.manual,
            "needs_restart": self.needs_restart,
            "note": self.note,
        }


@dataclass
class Finding:
    id: str
    category: str  # config | os | brew | package | error
    title: str
    severity: Severity
    detail: str = ""
    cves: list[str] = field(default_factory=list)
    exploited: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    fix: Fix | None = None
    # 판단 근거가 된 데이터 출처 (예: "Apple 보안 공지, CISA KEV")
    source: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "category": self.category,
            "title": self.title,
            "severity": self.severity.name,
            "detail": self.detail,
            "cves": self.cves,
            "exploited": self.exploited,
            "references": self.references,
            "source": self.source,
            "fix": self.fix.to_dict() if self.fix else None,
        }
