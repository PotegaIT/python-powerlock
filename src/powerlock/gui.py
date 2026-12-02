"""Graphical interface (tkinter). All work runs in a worker thread."""

from __future__ import annotations

import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from . import __version__
from .errors import AuthenticationError, FormatError
from .gui_core import DECRYPT, ENCRYPT, Job, run, validate


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        root.title(f"Powerlock {__version__}")
        root.resizable(False, False)
        self.results: "queue.Queue[tuple[bool, str]]" = queue.Queue()

        self.op = tk.StringVar(value=ENCRYPT)
        self.source = tk.StringVar()
        self.output = tk.StringVar()
        self.hide = tk.BooleanVar()
        self.weak = tk.BooleanVar()
        self.force = tk.BooleanVar()
        self.status = tk.StringVar(value="Ready.")

        pad = {"padx": 8, "pady": 4}
        frame = ttk.Frame(root, padding=10)
        frame.grid()

        ops = ttk.Frame(frame)
        ops.grid(row=0, column=0, columnspan=3, sticky="w", **pad)
        ttk.Radiobutton(ops, text="Encrypt", value=ENCRYPT, variable=self.op,
                        command=self._refresh).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(ops, text="Decrypt", value=DECRYPT, variable=self.op,
                        command=self._refresh).pack(side="left")

        ttk.Label(frame, text="Input:").grid(row=1, column=0, sticky="w", **pad)
        ttk.Entry(frame, textvariable=self.source, width=44).grid(row=1, column=1, **pad)
        bar = ttk.Frame(frame)
        bar.grid(row=1, column=2, **pad)
        ttk.Button(bar, text="File…", command=self._pick_file, width=7).pack(side="left")
        ttk.Button(bar, text="Folder…", command=self._pick_dir, width=7).pack(side="left", padx=(4, 0))

        ttk.Label(frame, text="Save to:").grid(row=2, column=0, sticky="w", **pad)
        ttk.Entry(frame, textvariable=self.output, width=44).grid(row=2, column=1, **pad)
        ttk.Button(frame, text="Folder…", command=self._pick_out, width=7).grid(row=2, column=2, **pad)

        ttk.Label(frame, text="Password:").grid(row=3, column=0, sticky="w", **pad)
        self.pw = ttk.Entry(frame, show="•", width=44)
        self.pw.grid(row=3, column=1, **pad)
        self.confirm_label = ttk.Label(frame, text="Confirm:")
        self.confirm_label.grid(row=4, column=0, sticky="w", **pad)
        self.pw2 = ttk.Entry(frame, show="•", width=44)
        self.pw2.grid(row=4, column=1, **pad)

        self.hide_box = ttk.Checkbutton(frame, variable=self.hide)
        self.hide_box.grid(row=5, column=1, sticky="w", **pad)
        self.weak_box = ttk.Checkbutton(
            frame, text="Allow a weak password (under 12 characters)", variable=self.weak)
        self.weak_box.grid(row=6, column=1, sticky="w", **pad)
        ttk.Checkbutton(frame, text="Overwrite an existing file", variable=self.force).grid(
            row=7, column=1, sticky="w", **pad)

        self.progress = ttk.Progressbar(frame, mode="determinate", length=420)
        self.progress.grid(row=8, column=0, columnspan=3, **pad)
        ttk.Label(frame, textvariable=self.status, wraplength=480).grid(
            row=9, column=0, columnspan=3, sticky="w", **pad)

        buttons = ttk.Frame(frame)
        buttons.grid(row=10, column=0, columnspan=3, sticky="e", **pad)
        self.start = ttk.Button(buttons, text="Start", command=self._start, width=14)
        self.start.pack(side="left", padx=4)
        ttk.Button(buttons, text="About", command=self._about, width=10).pack(side="left")
        self._refresh()

    # -- view state
    def _refresh(self) -> None:
        enc = self.op.get() == ENCRYPT
        for w in (self.confirm_label, self.pw2, self.weak_box):
            (w.grid if enc else w.grid_remove)()
        self.hide_box.config(
            text="Hide file names" if enc else "File names were encrypted (Powerlock 2.x only)")
        self.weak.set(False)
        self.hide.set(False)

    def _pick_file(self) -> None:
        path = filedialog.askopenfilename()
        if path:
            self.source.set(path)

    def _pick_dir(self) -> None:
        path = filedialog.askdirectory()
        if path:
            self.source.set(path)

    def _pick_out(self) -> None:
        path = filedialog.askdirectory()
        if path:
            self.output.set(path)

    def _about(self) -> None:
        from tkinter import messagebox

        messagebox.showinfo(
            "About Powerlock",
            f"Powerlock {__version__}\nAES-256-GCM with Argon2id.\n\n"
            "Potega IT — https://powerlock.potegait.com/",
        )

    # -- work
    def _lock(self, busy: bool) -> None:
        self.start.config(state="disabled" if busy else "normal")
        if busy:
            self.progress.config(mode="indeterminate")
            self.progress.start(12)
        else:
            self.progress.stop()
            # In indeterminate mode ttk keeps drawing the block where it stopped;
            # switching to determinate mode with value 0 gives an empty bar.
            self.progress.config(mode="determinate", value=0)

    def _start(self) -> None:
        job = Job(self.op.get(), self.source.get(), self.output.get(), self.pw.get(),
                  self.pw2.get(), self.hide.get(), self.weak.get(), self.force.get())
        problem = validate(job)
        if problem:
            self.status.set(problem)
            return
        self.status.set("Working… (key derivation can take a moment)")
        self._lock(True)
        threading.Thread(target=self._worker, args=(job,), daemon=True).start()
        self.root.after(100, self._poll)

    def _worker(self, job: Job) -> None:
        try:
            self.results.put((True, run(job)))
        except (AuthenticationError, FormatError) as exc:
            self.results.put((False, str(exc)))
        except FileExistsError as exc:
            self.results.put((False, f"Already exists: {exc}. Tick “Overwrite” for files."))
        except Exception as exc:  # shown to the user, never crashes the window
            self.results.put((False, str(exc)))

    def _poll(self) -> None:
        try:
            ok, message = self.results.get_nowait()
        except queue.Empty:
            self.root.after(100, self._poll)
            return
        self._lock(False)
        self.status.set(("Done. " if ok else "Error: ") + message)
        self.pw.delete(0, tk.END)
        self.pw2.delete(0, tk.END)


def _set_icon(root: tk.Tk) -> None:
    """Use the Powerlock icon for the window (the menu entry gets it from the .desktop file)."""
    icon = Path(__file__).with_name("powerlock.png")
    try:
        image = tk.PhotoImage(file=str(icon))
        root.iconphoto(True, image)
        root._powerlock_icon = image  # type: ignore[attr-defined]  # keep a reference
    except tk.TclError:
        pass  # a missing or unreadable icon must never stop the program


def main() -> None:
    # className "powerlock" gives the window the class "Powerlock" (matches StartupWMClass).
    root = tk.Tk(className="powerlock")
    _set_icon(root)
    App(root)
    root.mainloop()


if __name__ == "__main__":  # pragma: no cover
    main()
