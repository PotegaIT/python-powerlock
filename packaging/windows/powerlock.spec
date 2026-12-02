# PyInstaller spec: one folder with Powerlock.exe (GUI) and powerlock-cli.exe (console).
# Build from the repository root:  pyinstaller packaging/windows/powerlock.spec
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parents[1]
SRC = str(ROOT / "src")
ICON = str(ROOT / "src" / "powerlock" / "powerlock.png")  # converted automatically (needs Pillow)
DATAS = [(str(ROOT / "src" / "powerlock" / "powerlock.png"), "powerlock")]

gui = Analysis([str(ROOT / "packaging/windows/gui_entry.py")], pathex=[SRC], datas=DATAS)
cli = Analysis([str(ROOT / "packaging/windows/cli_entry.py")], pathex=[SRC])

gui_exe = EXE(PYZ(gui.pure), gui.scripts, [], exclude_binaries=True,
              name="Powerlock", console=False, icon=ICON)
cli_exe = EXE(PYZ(cli.pure), cli.scripts, [], exclude_binaries=True,
              name="powerlock-cli", console=True, icon=ICON)

COLLECT(gui_exe, gui.binaries, gui.datas,
        cli_exe, cli.binaries, cli.datas,
        name="Powerlock")
