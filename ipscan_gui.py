"""ipscan_gui: a terminal-style window for the ipscan network scanner.

The window starts on the network this computer is connected to. Press
[ Scan ] (or Return) to find the live hosts, [ Stop ] to cancel a scan, and
[ Save CSV ] to write the last results to a file in your home folder.
The scan runs in a background thread so the window stays responsive.
"""

from __future__ import annotations

import csv
import dataclasses
import queue
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import font as tkfont

import ipscan
import netinfo
import splash

BG = "#000000"
FG = "#8fd8ff"  # light blue text
DIM = "#2f5fb3"  # dark blue text
ERR = "#ff5555"
PROMPT = "$ "
FALLBACK_NETWORK = "192.168.1.0/24"


TERMINAL_WATERMARK = Path(__file__).with_name("terminal_watermark.png")
PAD = 12
MAX_LINES = 2000
COLOURS = {"dim": DIM, "err": ERR}


class Terminal(tk.Canvas):
    """Scrolling text output drawn on a canvas, so a faint picture can sit behind it.

    Shows the newest lines that fit. Text cannot be selected here.
    """

    def __init__(self, master: tk.Misc, font: tkfont.Font) -> None:
        super().__init__(master, bg=BG, highlightthickness=0, borderwidth=0)
        self.font = font
        self.line_height = font.metrics("linespace") + 2
        self.lines: list[tuple[str, str | None]] = []
        self.picture: tk.PhotoImage | None = None
        try:
            self.picture = tk.PhotoImage(file=str(TERMINAL_WATERMARK))
        except tk.TclError:
            pass  # no picture file: plain black terminal
        self.bind("<Configure>", lambda _e: self.redraw())

    def write(self, text: str, tag: str | None = None) -> None:
        self.lines.extend((line, tag) for line in text.splitlines())
        del self.lines[:-MAX_LINES]
        self.redraw()

    def redraw(self) -> None:
        self.delete("all")
        width, height = self.winfo_width(), self.winfo_height()
        if self.picture is not None:
            self.create_image(width // 2, height // 2, image=self.picture)
        rows = max(1, (height - 2 * PAD) // self.line_height)
        for row, (line, tag) in enumerate(self.lines[-rows:]):
            self.create_text(
                PAD, PAD + row * self.line_height, text=line, anchor="nw",
                font=self.font, fill=COLOURS.get(tag, FG),
            )


class ScannerWindow:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.events: queue.Queue[tuple[str, str]] = queue.Queue()
        self.busy = False
        self.stop_event = threading.Event()
        self.last_results: list[netinfo.HostInfo] = []

        root.title("ipscan")
        root.geometry("900x520")
        root.configure(bg=BG)

        mono = tkfont.nametofont("TkFixedFont").copy()
        mono.configure(family=_monospace_family(), size=13)
        self.mono = mono

        self.output = Terminal(root, font=mono)
        self.output.pack(fill="both", expand=True)

        bar = tk.Frame(root, bg=BG)
        bar.pack(fill="x", padx=12, pady=(0, 10))
        tk.Label(bar, text=PROMPT + "ipscan ", bg=BG, fg=FG, font=mono).pack(side="left")
        self.entry = tk.Entry(
            bar, bg=BG, fg=FG, font=mono, insertbackground=FG,
            relief="flat", highlightthickness=0, borderwidth=0,
        )
        self.entry.pack(side="left", fill="x", expand=True)
        self.entry.insert(0, netinfo.default_network() or FALLBACK_NETWORK)
        self.entry.bind("<Return>", lambda _e: self.start_scan())
        self.entry.focus_set()

        self.save_button = self._button(bar, "[ Save CSV ]", self.save_csv)
        self.stop_button = self._button(bar, "[ Stop ]", self.stop_scan, state="disabled")
        self.scan_button = self._button(bar, "[ Scan ]", self.start_scan)

        root.bind("<Escape>", lambda _e: root.destroy())
        self.write(f"{PROMPT}ipscan — press [ Scan ] or Return. Esc closes.\n", "dim")
        self.root.after(100, self.poll)

    def _button(self, parent, text, command, state="normal") -> tk.Button:
        button = tk.Button(
            parent, text=text, command=command, bg=BG, fg=FG,
            activebackground=DIM, activeforeground=FG, font=self.mono,
            relief="flat", highlightthickness=0, borderwidth=0, cursor="hand2",
            state=state, disabledforeground=DIM,
        )
        button.pack(side="right", padx=(12, 0))
        return button

    def write(self, text: str, tag: str | None = None) -> None:
        self.output.write(text, tag)

    def start_scan(self) -> None:
        if self.busy:
            return
        spec = self.entry.get().strip()
        if not spec:
            return
        if spec.lower().startswith("name "):
            self.name_device(spec[5:].strip())
            return
        try:
            targets = ipscan.parse_targets(spec)
        except ValueError as exc:
            self.write(f"ipscan: error: {exc}\n", "err")
            return

        self.busy = True
        self.stop_event = threading.Event()
        self._set_running(True)
        self.write(f"\n{PROMPT}ipscan {spec}\n", "dim")
        self.write(f"scanning {len(targets)} address(es)...\n", "dim")
        threading.Thread(
            target=self._worker, args=(targets, self.stop_event), daemon=True
        ).start()

    def name_device(self, text: str) -> None:
        """Handle 'name <ip> <new name>': save the name for a device from the last scan."""
        ip, _, new_name = text.partition(" ")
        new_name = new_name.strip()
        if not ip or not new_name:
            self.write("usage: name <ip> <name>   e.g. name 192.168.1.18 Living room TV\n", "err")
            return
        match = next((info for info in self.last_results if info.ip == ip), None)
        if match is None or match.mac == netinfo.UNKNOWN:
            self.write(f"{ip} is not in the last scan with a known MAC. Scan first.\n", "err")
            return
        netinfo.save_name(match.mac, new_name)
        self.write(f"saved name '{new_name}' for {ip} ({match.mac}). Scan again to see it.\n", "dim")

    def stop_scan(self) -> None:
        if self.busy and not self.stop_event.is_set():
            self.stop_event.set()
            self.write("stopping...\n", "dim")

    def save_csv(self) -> None:
        if not self.last_results:
            self.write("nothing to save: run a scan first\n", "err")
            return
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = Path.home() / f"ipscan-{stamp}.csv"
        fields = [f.name for f in dataclasses.fields(netinfo.HostInfo)]
        with path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields)
            writer.writeheader()
            for info in self.last_results:
                writer.writerow(dataclasses.asdict(info))
        self.write(f"saved {len(self.last_results)} rows to {path}\n", "dim")

    def _set_running(self, running: bool) -> None:
        self.scan_button.configure(state="disabled" if running else "normal")
        self.stop_button.configure(state="normal" if running else "disabled")

    def _worker(self, targets, stop: threading.Event) -> None:
        started = time.monotonic()
        before = netinfo.traffic_bytes()
        found = []
        try:
            found = sorted(ipscan.scan(targets, stop=stop))
            latencies = ipscan.measure_latency([ip for ip, _ in found])
            infos = netinfo.gather(
                found, before, netinfo.traffic_bytes(),
                latencies=latencies, names=netinfo.load_names(), mdns=True,
            )
            self.last_results = infos
            self.events.put(("hit", netinfo.HEADER + "\n"))
            for info in infos:
                self.events.put(("hit", netinfo.format_row(info) + "\n"))
        except RuntimeError as exc:
            self.events.put(("err", f"ipscan: error: {exc}\n"))
        elapsed = time.monotonic() - started
        note = " (stopped)" if stop.is_set() else ""
        self.events.put(
            ("done", f"done{note}: {len(found)} up of {len(targets)} in {elapsed:.1f}s\n")
        )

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
                    self._set_running(False)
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
    root.withdraw()  # keep the main window hidden until the splash is done
    ScannerWindow(root)

    def reveal() -> None:
        root.deiconify()
        root.lift()

    splash.Splash(root, on_done=reveal)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
