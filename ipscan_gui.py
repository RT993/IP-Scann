"""ipscan_gui: a terminal-style window for the ipscan network scanner.

Type an IPv4 address or CIDR network at the prompt and press Return.
The scan runs in a background thread so the window stays responsive.
"""

from __future__ import annotations

import queue
import threading
import time
import tkinter as tk
from tkinter import font as tkfont

import ipscan
import netinfo

BG = "#000000"
FG = "#33ff33"
DIM = "#2a7a2a"
ERR = "#ff5555"
PROMPT = "$ "


class ScannerWindow:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.events: queue.Queue[tuple[str, str]] = queue.Queue()
        self.busy = False

        root.title("ipscan")
        root.geometry("760x480")
        root.configure(bg=BG)

        mono = tkfont.nametofont("TkFixedFont").copy()
        mono.configure(family=_monospace_family(), size=13)

        self.output = tk.Text(
            root, bg=BG, fg=FG, font=mono, insertbackground=FG,
            relief="flat", borderwidth=0, padx=12, pady=10, wrap="word",
            selectbackground=DIM, state="disabled",
        )
        self.output.tag_configure("dim", foreground=DIM)
        self.output.tag_configure("err", foreground=ERR)
        self.output.pack(fill="both", expand=True)

        bar = tk.Frame(root, bg=BG)
        bar.pack(fill="x", padx=12, pady=(0, 10))
        tk.Label(bar, text=PROMPT + "ipscan ", bg=BG, fg=FG, font=mono).pack(side="left")
        self.entry = tk.Entry(
            bar, bg=BG, fg=FG, font=mono, insertbackground=FG,
            relief="flat", highlightthickness=0, borderwidth=0,
        )
        self.entry.pack(side="left", fill="x", expand=True)
        self.entry.insert(0, "192.168.1.0/24")
        self.entry.bind("<Return>", lambda _e: self.start_scan())
        self.entry.focus_set()
        self.scan_button = tk.Button(
            bar, text="[ Scan ]", command=self.start_scan, bg=BG, fg=FG,
            activebackground=DIM, activeforeground=FG, font=mono,
            relief="flat", highlightthickness=0, borderwidth=0, cursor="hand2",
        )
        self.scan_button.pack(side="right", padx=(12, 0))

        root.bind("<Escape>", lambda _e: root.destroy())
        self.write(f"{PROMPT}ipscan — type a host or network and press Return\n", "dim")
        self.root.after(100, self.poll)

    def write(self, text: str, tag: str | None = None) -> None:
        self.output.configure(state="normal")
        self.output.insert("end", text, tag or ())
        self.output.see("end")
        self.output.configure(state="disabled")

    def start_scan(self) -> None:
        if self.busy:
            return
        spec = self.entry.get().strip()
        if not spec:
            return
        try:
            targets = ipscan.parse_targets(spec)
        except ValueError as exc:
            self.write(f"ipscan: error: {exc}\n", "err")
            return

        self.busy = True
        self.write(f"\n{PROMPT}ipscan {spec}\n", "dim")
        self.write(f"scanning {len(targets)} address(es)...\n", "dim")
        threading.Thread(target=self._worker, args=(targets, spec), daemon=True).start()

    def _worker(self, targets, spec: str) -> None:
        started = time.monotonic()
        before = netinfo.traffic_bytes()
        found = []
        try:
            found = sorted(ipscan.scan(targets))
            infos = netinfo.gather(found, before, netinfo.traffic_bytes())
            self.events.put(("hit", netinfo.HEADER + "\n"))
            for info in infos:
                self.events.put(("hit", netinfo.format_row(info) + "\n"))
        except RuntimeError as exc:
            self.events.put(("err", f"ipscan: error: {exc}\n"))
        elapsed = time.monotonic() - started
        self.events.put(("done", f"done: {len(found)} up of {len(targets)} in {elapsed:.1f}s\n"))

    def poll(self) -> None:
        try:
            while True:
                kind, text = self.events.get_nowait()
                if kind == "hit":
                    self.write(text, None)
                elif kind == "err":
                    self.write(text, "err")
                else:
                    self.write(text, "dim")
                    self.busy = False
        except queue.Empty:
            pass
        self.root.after(100, self.poll)


def _monospace_family() -> str:
    """Prefer a terminal-style monospace font when one is installed."""
    families = set(tkfont.families())
    for name in ("Menlo", "SF Mono", "DejaVu Sans Mono", "Courier New", "Courier"):
        if name in families:
            return name
    return "TkFixedFont"


def main() -> int:
    root = tk.Tk()
    ScannerWindow(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
