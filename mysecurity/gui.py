"""데스크톱 앱 화면 (tkinter). 직원이 버튼으로 점검하고, 고른 항목만 조치한다.

점검·조치는 백그라운드 스레드에서 돌리고, 화면 갱신은 큐를 통해 메인 스레드에서만 한다.
"""
from __future__ import annotations

import queue
import threading
import tkinter as tk
from collections import Counter
from tkinter import messagebox, ttk

from . import __version__, report, runner
from .core import HISTORY, REPORT_DIR, collect
from .fixer import log_entry
from .models import Finding, Severity
from .system import is_admin, prepare_environment, system_info
from .util import IS_MAC, IS_WINDOWS, format_command

COLORS = {
    Severity.CRITICAL: "#b91c1c", Severity.HIGH: "#dc2626", Severity.MEDIUM: "#b45309",
    Severity.LOW: "#0e7490", Severity.INFO: "#6b7280",
}
CHECKED, UNCHECKED = "☑", "☐"
INTRO = "'점검 시작'을 누르면 이 PC의 보안 업데이트, 보안 설정, 설치된 프로그램을 점검합니다. (1~3분 소요)"


def action_label(f: Finding) -> str:
    if not f.fix:
        return "—"
    if not f.fix.manual:
        return "자동 조치"
    return "설정 열기" if f.fix.commands else "안내"


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.findings: dict[str, Finding] = {}
        self.checked: set[str] = set()
        self.events: queue.Queue = queue.Queue()
        self.report_path = None
        self._build()
        self.root.after(100, self._poll)

    # ── 화면 구성 ─────────────────────────────────────────────
    def _build(self) -> None:
        root = self.root
        root.title(f"mysecurity {__version__} — PC 보안 점검")
        root.geometry("1100x720")
        root.minsize(900, 560)

        style = ttk.Style(root)
        base = "Malgun Gothic" if IS_WINDOWS else "Apple SD Gothic Neo" if IS_MAC else "TkDefaultFont"
        style.configure("Title.TLabel", font=(base, 18, "bold"))
        style.configure("Muted.TLabel", foreground="#6b7280")
        style.configure("Summary.TLabel", font=(base, 12))
        style.configure("Treeview", rowheight=28, font=(base, 11))
        style.configure("Treeview.Heading", font=(base, 11, "bold"))

        top = ttk.Frame(root, padding=(16, 14, 16, 6))
        top.pack(fill="x")
        ttk.Label(top, text="PC 보안 점검", style="Title.TLabel").pack(side="left")
        self.info_label = ttk.Label(top, text="", style="Muted.TLabel")
        self.info_label.pack(side="left", padx=14, pady=(6, 0))
        self.report_btn = ttk.Button(top, text="리포트 열기", command=self.open_report, state="disabled")
        self.report_btn.pack(side="right")
        self.fix_btn = ttk.Button(top, text="선택 항목 조치", command=self.start_fix, state="disabled")
        self.fix_btn.pack(side="right", padx=6)
        self.scan_btn = ttk.Button(top, text="점검 시작", command=self.start_scan)
        self.scan_btn.pack(side="right")

        self.summary = ttk.Label(root, text=INTRO, style="Summary.TLabel", padding=(16, 4, 16, 8))
        self.summary.pack(fill="x")

        paned = ttk.PanedWindow(root, orient="vertical")
        paned.pack(fill="both", expand=True, padx=16)

        upper = ttk.Frame(paned)
        columns = ("check", "severity", "title", "action", "status")
        self.tree = ttk.Treeview(upper, columns=columns, show="headings", selectmode="browse")
        for col, text, width, anchor, stretch in [
            ("check", "선택", 54, "center", False), ("severity", "심각도", 70, "center", False),
            ("title", "항목", 620, "w", True), ("action", "조치", 90, "center", False),
            ("status", "결과", 90, "center", False),
        ]:
            self.tree.heading(col, text=text, command=self.toggle_all if col == "check" else "")
            self.tree.column(col, width=width, anchor=anchor, stretch=stretch)
        for sev, color in COLORS.items():
            self.tree.tag_configure(sev.name, foreground=color)
        scroll = ttk.Scrollbar(upper, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<space>", lambda e: self._toggle(self.tree.focus()))
        self.tree.bind("<<TreeviewSelect>>", lambda e: self._show_detail(self.tree.focus()))

        self.tabs = ttk.Notebook(paned)
        self.detail = self._text_box(self.tabs)
        self.log = self._text_box(self.tabs)
        self.tabs.add(self.detail.master, text="상세 내용")
        self.tabs.add(self.log.master, text="실행 로그")
        paned.add(upper, weight=3)
        paned.add(self.tabs, weight=2)

        bottom = ttk.Frame(root, padding=(16, 8))
        bottom.pack(fill="x")
        self.progress = ttk.Progressbar(bottom, mode="indeterminate", length=160)
        self.progress.pack(side="left")
        self.status = ttk.Label(bottom, text="")
        self.status.pack(side="left", padx=10)
        ttk.Label(bottom, text="선택 칸을 눌러 조치할 항목을 고르세요. 실행될 명령은 '상세 내용'에서 확인할 수 있습니다.",
                  style="Muted.TLabel").pack(side="right")

    def _text_box(self, parent) -> tk.Text:
        frame = ttk.Frame(parent)
        text = tk.Text(frame, wrap="word", padx=12, pady=10, relief="flat", height=10, state="disabled")
        scroll = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        text.tag_configure("h", font=("TkDefaultFont", 14, "bold"), spacing3=6)
        text.tag_configure("b", font=("TkDefaultFont", 12, "bold"), spacing1=8)
        text.tag_configure("red", foreground="#b91c1c")
        text.tag_configure("mono", font=("Menlo" if IS_MAC else "Consolas", 11), foreground="#374151")
        return text

    # ── 이벤트 처리 (메인 스레드) ─────────────────────────────────
    def _poll(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                getattr(self, f"_on_{kind}")(payload)
        except queue.Empty:
            pass
        self.root.after(100, self._poll)

    def _set_busy(self, busy: bool, message: str = "") -> None:
        state = "disabled" if busy else "normal"
        self.scan_btn.configure(state=state)
        self.fix_btn.configure(state="disabled" if busy or not self.findings else "normal")
        self.report_btn.configure(state="disabled" if busy or not self.report_path else "normal")
        if busy:
            self.progress.start(12)
        else:
            self.progress.stop()
        self.status.configure(text=message)

    def _on_progress(self, message: str) -> None:
        self.status.configure(text=message)
        self._on_log(message)

    def _on_log(self, line: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", line + "\n", "mono")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _on_error(self, message: str) -> None:
        self._set_busy(False)
        messagebox.showerror("오류", message)

    def _on_scanned(self, payload) -> None:
        info, findings, html_path = payload
        self.report_path = html_path
        self.info_label.configure(text=f"{info['os']} · {info['model']}")
        self.findings = {f.id: f for f in findings}
        self.checked = {f.id for f in findings if f.fix and not f.fix.manual and f.severity >= Severity.MEDIUM}
        self.tree.delete(*self.tree.get_children())
        for f in findings:
            self.tree.insert("", "end", iid=f.id, tags=(f.severity.name,), values=(
                self._mark(f), f.severity.label, f.title, action_label(f), ""))
        counts = Counter(f.severity for f in findings)
        urgent = counts[Severity.CRITICAL] + counts[Severity.HIGH]
        self.summary.configure(text=(
            f"발견 {len(findings)}건 — {report.counts_line(findings)}.  "
            + (f"긴급·높음 {urgent}건을 먼저 조치하세요." if urgent else "심각한 문제는 없습니다.")))
        self._set_busy(False, "점검 완료")
        if findings:
            self.tree.selection_set(findings[0].id)
            self.tree.focus(findings[0].id)

    def _on_fix_status(self, payload) -> None:
        fid, text = payload
        if self.tree.exists(fid):
            self.tree.set(fid, "status", text)

    def _on_fix_done(self, stats: Counter) -> None:
        self._set_busy(False, "조치 완료")
        message = (f"적용 {stats['applied']}건 · 실패 {stats['failed']}건 · 설정 화면 {stats['manual']}건\n\n"
                   + ("재시동이 필요한 항목이 있습니다. 작업을 저장한 뒤 PC를 재시동하세요.\n\n" if stats["restart"] else "")
                   + ("실패한 항목은 '실행 로그' 탭에서 원인을 확인하세요.\n\n" if stats["failed"] else "")
                   + "다시 점검해서 결과를 확인할까요?")
        if messagebox.askyesno("조치 결과", message):
            self.start_scan()

    # ── 목록 선택 ────────────────────────────────────────────
    def _mark(self, f: Finding) -> str:
        if not f.fix:
            return ""
        return CHECKED if f.id in self.checked else UNCHECKED

    def _toggle(self, fid: str) -> None:
        f = self.findings.get(fid)
        if not f or not f.fix:
            return
        self.checked ^= {fid}
        self.tree.set(fid, "check", self._mark(f))

    def toggle_all(self) -> None:
        fixable = {fid for fid, f in self.findings.items() if f.fix}
        self.checked = set() if fixable <= self.checked else fixable
        for fid, f in self.findings.items():
            self.tree.set(fid, "check", self._mark(f))

    def _on_click(self, event) -> None:
        if self.tree.identify("region", event.x, event.y) == "cell" and self.tree.identify_column(event.x) == "#1":
            self._toggle(self.tree.identify_row(event.y))

    def _show_detail(self, fid: str) -> None:
        f = self.findings.get(fid)
        box = self.detail
        box.configure(state="normal")
        box.delete("1.0", "end")
        if f:
            box.insert("end", f"[{f.severity.label}] {f.title}\n", "h")
            if f.exploited:
                box.insert("end", f"실제 공격에 악용된 취약점: {', '.join(f.exploited)}\n", "red")
            if f.detail:
                box.insert("end", f.detail + "\n")
            if f.cves:
                shown = ", ".join(f.cves[:40]) + (f" 외 {len(f.cves) - 40}건" if len(f.cves) > 40 else "")
                box.insert("end", f"\nCVE {len(f.cves)}건\n", "b")
                box.insert("end", shown + "\n")
            if f.fix:
                fix = f.fix
                box.insert("end", "\n조치 방법\n", "b")
                box.insert("end", fix.summary + "\n")
                for cmd in fix.commands:
                    box.insert("end", format_command(cmd) + "\n", "mono")
                flags = [text for cond, text in [
                    (fix.admin, "관리자 권한 필요 — 조치할 때 암호 입력(또는 UAC 확인) 창이 뜹니다."),
                    (fix.needs_restart, "적용하려면 재시동이 필요합니다."),
                    (fix.manual, "자동으로 바꾸지 않고 설정 화면만 열어 드립니다. 화면에서 직접 바꿔 주세요."),
                ] if cond]
                for text in flags + ([fix.note] if fix.note else []):
                    box.insert("end", f"※ {text}\n")
            source = f.source or ("이 PC의 설정을 직접 확인" if f.category == "config" else "")
            if source:
                box.insert("end", "\n출처\n", "b")
                box.insert("end", source + "\n")
            if f.references:
                box.insert("end", "\n참고\n", "b")
                box.insert("end", "\n".join(r for r in f.references[:10] if r) + "\n")
            box.insert("end", f"\nid: {f.id}\n", "mono")
        box.configure(state="disabled")
        self.tabs.select(0)

    # ── 점검 ────────────────────────────────────────────────
    def start_scan(self) -> None:
        self._set_busy(True, "점검 중…")
        self.tree.delete(*self.tree.get_children())
        self.findings, self.checked = {}, set()
        self.summary.configure(text="점검 중입니다. 네트워크 상태에 따라 1~3분 걸릴 수 있습니다.")
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self) -> None:
        try:
            info = system_info()
            findings = collect(progress=lambda m: self.events.put(("progress", m)))
            _, html_path = report.save(findings, info, REPORT_DIR)
            self.events.put(("scanned", (info, findings, html_path)))
        except Exception as e:
            self.events.put(("error", f"점검 중 오류가 발생했습니다.\n{type(e).__name__}: {e}"))

    def open_report(self) -> None:
        if self.report_path:
            report.open_file(self.report_path)

    # ── 조치 ────────────────────────────────────────────────
    def start_fix(self) -> None:
        targets = [self.findings[fid] for fid in self.tree.get_children() if fid in self.checked]
        if not targets:
            messagebox.showinfo("조치", "조치할 항목의 '선택' 칸을 눌러 체크하세요.")
            return
        lines = [f"• {f.fix.summary}"
                 + (" [관리자 권한]" if f.fix.admin else "") + (" [재시동 필요]" if f.fix.needs_restart else "")
                 + (" [설정 화면 열기]" if f.fix.manual else "") for f in targets]
        if len(lines) > 15:
            lines = lines[:15] + [f"… 외 {len(lines) - 15}건"]
        admin = any(f.fix.admin and not f.fix.manual for f in targets) and not is_admin()
        message = (f"다음 {len(targets)}개 항목을 조치합니다.\n\n" + "\n".join(lines)
                   + ("\n\n관리자 권한이 필요한 항목은 암호 입력(또는 UAC 확인) 창이 한 번 뜹니다." if admin else "")
                   + "\n\n계속할까요?")
        if not messagebox.askyesno("조치 확인", message):
            return
        self._set_busy(True, "조치 중… 창을 닫지 마세요.")
        self.tabs.select(1)
        threading.Thread(target=self._fix_worker, args=(targets,), daemon=True).start()

    def _fix_worker(self, targets: list[Finding]) -> None:
        stats: Counter = Counter()
        say = lambda line: self.events.put(("log", line))  # noqa: E731

        def finish(f: Finding, codes: list[int]) -> None:
            ok = bool(codes) and all(c == 0 for c in codes)
            stats["applied" if ok else "failed"] += 1
            stats["restart"] += int(ok and f.fix.needs_restart)
            self.events.put(("fix_status", (f.id, "적용됨" if ok else "실패")))
            log_entry(HISTORY, f, f.fix.commands, codes)

        auto = [f for f in targets if not f.fix.manual]
        elevated = [f for f in auto if f.fix.admin and not is_admin()]
        for f in targets:
            self.events.put(("fix_status", (f.id, "대기")))

        # 관리자 권한이 필요한 조치는 한 번의 암호/UAC 확인으로 묶어서 실행한다
        if elevated:
            say("\n▶ 관리자 권한으로 실행: " + ", ".join(f.fix.summary for f in elevated))
            for f in elevated:
                self.events.put(("fix_status", (f.id, "진행 중…")))
            for f, code in zip(elevated, runner.run_elevated([f.fix.commands for f in elevated], say)):
                finish(f, [code])

        for f in auto:
            if f in elevated:
                continue
            say(f"\n▶ {f.fix.summary}")
            self.events.put(("fix_status", (f.id, "진행 중…")))
            finish(f, runner.execute(f.fix.commands, admin=f.fix.admin, capture=True, output=say,
                                     stop_on_error=f.fix.stop_on_error))

        for f in targets:
            if not f.fix.manual:
                continue
            say(f"\n▶ {f.fix.summary}")
            if f.fix.note:
                say(f"  ※ {f.fix.note}")
            runner.execute(f.fix.commands, admin=False, capture=True, output=say)
            stats["manual"] += 1
            self.events.put(("fix_status", (f.id, "설정 열림" if f.fix.commands else "안내 확인")))
        self.events.put(("fix_done", stats))


def main() -> None:
    if IS_WINDOWS:
        try:  # 고해상도 화면에서 글자가 흐리게 보이지 않도록
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    prepare_environment()
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
