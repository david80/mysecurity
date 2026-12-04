"""설치형 앱 진입점 (PyInstaller). 인자가 있으면 명령행, 없으면 앱 화면으로 실행한다."""
import sys

# 오래된 macOS는 Finder에서 실행할 때 -psn_... 인자를 붙인다
args = [a for a in sys.argv[1:] if not a.startswith("-psn")]

if args:
    from mysecurity.cli import main as cli_main
    sys.exit(cli_main(args))

from mysecurity.gui import main as gui_main

gui_main()
