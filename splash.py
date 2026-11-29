"""splash: an animated radar launch screen for ipscan.

Shows rings that draw in, a sweeping beam, network nodes that light up as
the beam passes, and the app name typing itself out. It then fades away and
calls ``on_done`` so the main window can appear. Click the splash to skip it.
"""

from __future__ import annotations

import math
import time
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import font as tkfont

WATERMARK = Path(__file__).with_name("splash_watermark.png")

BG = "#0b1220"
CYAN = "#22f0ff"
DEEP = "#1f7fd9"
TEXT = "#bff7ff"
MUTED = "#4f8fb0"

W, H = 560, 450
CX, CY = W // 2, 185
R = 150  # outer ring radius
RINGS = 6
FRAME_MS = 16  # about 60 frames per second
DURATION = 3.2  # seconds in total
FADE_START = 2.6
SWEEP_PERIOD = 2.2  # seconds per revolution
TRAIL = 26

# (fraction of R, angle in degrees) for the network nodes
NODES = [
    (0.35, 30), (0.60, -40), (0.80, 110), (0.45, 160), (0.90, 200), (0.55, 250),
    (0.25, 300), (0.85, 20), (0.70, 130), (0.40, 220), (0.95, 320), (0.65, 80),
]


def _mix(a: str, b: str, t: float) -> str:
    """Blend two '#rrggbb' colours; t=0 gives a, t=1 gives b."""
    t = max(0.0, min(1.0, t))
    ca = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    cb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(round(x + (y - x) * t) for x, y in zip(ca, cb))


def _clamp01(x: float) -> float:
    return max(0.0, min(1.0, x))


def _mono_family() -> str:
    families = set(tkfont.families())
    for name in ("Menlo", "SF Mono", "DejaVu Sans Mono", "Courier New", "Courier"):
        if name in families:
            return name
    return "TkFixedFont"


class Splash:
    def __init__(self, root: tk.Tk, on_done: Callable[[], None]) -> None:
        self.on_done = on_done
        self.finished = False
        self.top = tk.Toplevel(root)
        self.top.overrideredirect(True)  # no title bar, like a launch screen
        self.top.configure(bg=BG)
        screen_w, screen_h = root.winfo_screenwidth(), root.winfo_screenheight()
        self.top.geometry(f"{W}x{H}+{(screen_w - W) // 2}+{(screen_h - H) // 3}")

        self.canvas = tk.Canvas(self.top, width=W, height=H, bg=BG, highlightthickness=0)
        self.canvas.pack()
        self.canvas.bind("<Button-1>", lambda _e: self._finish())

        family = _mono_family()
        self.title_font = tkfont.Font(family=family, size=24, weight="bold")
        self.sub_font = tkfont.Font(family=family, size=12)

        # Faded radar picture behind everything. Optional: no file, no picture.
        self.watermark = None
        try:
            self.watermark = tk.PhotoImage(file=str(WATERMARK))
        except tk.TclError:
            pass
        self.start = time.monotonic()
        self.tick()

    def tick(self) -> None:
        if self.finished:
            return
        t = time.monotonic() - self.start
        self.canvas.delete("all")
        if self.watermark is not None:
            self.canvas.create_image(0, 0, image=self.watermark, anchor="nw")
        self._rings(t)
        self._crosshair(t)
        theta = (t / SWEEP_PERIOD) * 2 * math.pi if t > 0.5 else None
        self._nodes(t, theta)
        if theta is not None:
            self._sweep(theta)
        self._text(t)
        self.canvas.create_oval(CX - 5, CY - 5, CX + 5, CY + 5, fill=CYAN, outline="")

        if t >= DURATION:
            self._finish()
            return
        if t >= FADE_START:
            self.top.attributes("-alpha", _clamp01(1 - (t - FADE_START) / (DURATION - FADE_START)))
        self.top.after(FRAME_MS, self.tick)

    def _rings(self, t: float) -> None:
        for i in range(RINGS):
            appear = _clamp01((t - 0.1 - i * 0.12) / 0.3)
            if appear <= 0:
                continue
            r = R * (i + 1) / RINGS
            colour = _mix(BG, _mix(CYAN, DEEP, i / (RINGS - 1)), appear)
            width = 3 if i == RINGS - 1 else 2
            self.canvas.create_oval(CX - r, CY - r, CX + r, CY + r, outline=colour, width=width)

    def _crosshair(self, t: float) -> None:
        appear = _clamp01((t - 0.3) / 0.4)
        if appear <= 0:
            return
        colour = _mix(BG, DEEP, appear)
        reach = R + 22
        self.canvas.create_line(CX - reach, CY, CX + reach, CY, fill=colour, width=2)
        self.canvas.create_line(CX, CY - reach, CX, CY + reach, fill=colour, width=2)

    def _nodes(self, t: float, theta: float | None) -> None:
        points = []
        for i, (frac, deg) in enumerate(NODES):
            angle = math.radians(deg)
            r = frac * R
            x, y = CX + r * math.cos(angle), CY - r * math.sin(angle)
            points.append((x, y, angle))

        # Connection lines between neighbouring nodes, drawn in once they appear.
        edge_appear = _clamp01((t - 1.0) / 0.6)
        if edge_appear > 0:
            edge_colour = _mix(BG, DEEP, 0.55 * edge_appear)
            for i in range(len(points)):
                x1, y1, _ = points[i]
                x2, y2, _ = points[(i + 1) % len(points)]
                self.canvas.create_line(x1, y1, x2, y2, fill=edge_colour, width=1)

        for i, (x, y, angle) in enumerate(points):
            appear = _clamp01((t - 0.8 - i * 0.05) / 0.3)
            if appear <= 0:
                continue
            pulse = 0.5 + 0.5 * math.sin(t * 3 + i)
            flash = 0.0
            if theta is not None:
                diff = (theta - angle) % (2 * math.pi)
                flash = _clamp01(1 - diff / 0.6)  # lights up as the beam passes
            colour = _mix(DEEP, CYAN, max(0.5 * pulse, flash)) if appear >= 1 else _mix(BG, DEEP, appear)
            size = 4 + 2 * flash
            self.canvas.create_oval(x - size, y - size, x + size, y + size, fill=colour, outline="")

    def _sweep(self, theta: float) -> None:
        for k in range(TRAIL, -1, -1):  # draw the faint tail first, the head last
            a = theta - k * 0.035
            fade = 1 - k / TRAIL
            colour = _mix(BG, CYAN, fade ** 1.6)
            x = CX + R * math.cos(a)
            y = CY - R * math.sin(a)
            self.canvas.create_line(CX, CY, x, y, fill=colour, width=3 if k == 0 else 2)

    def _text(self, t: float) -> None:
        title = "ipscan"
        typed = title[: int(_clamp01((t - 1.0) / 0.6) * len(title) + 0.001)]
        if typed:
            self.canvas.create_text(W / 2, CY + R + 42, text=typed, fill=TEXT, font=self.title_font)

        sub = "scanning your network"
        if t > 1.7:
            count = int(_clamp01((t - 1.7) / 0.9) * len(sub) + 0.001)
            cursor = "_" if int(t * 2) % 2 == 0 else " "
            self.canvas.create_text(
                W / 2, CY + R + 72, text=sub[:count] + cursor, fill=MUTED, font=self.sub_font
            )

    def _finish(self) -> None:
        if self.finished:
            return
        self.finished = True
        self.top.destroy()
        self.on_done()
