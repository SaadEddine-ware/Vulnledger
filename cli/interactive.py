#!/usr/bin/env python3
"""
vulnledger — beautiful CLI interface for SBOM scanning.
UI layer. Calls scan_project_and_report from main.py for the actual scan.
"""

import sys
import time
import threading
import atexit
from pathlib import Path

# POSIX-only terminal controls; plain input() is used on Windows instead.
try:
    import select
    import tty
    import termios
except ImportError:  # pragma: no cover - Windows
    select = tty = termios = None

# Pillow is only needed for the legacy image splash (the optional 'full' extra).
try:
    from PIL import Image, ImageEnhance
except ImportError:  # pragma: no cover - optional dependency
    Image = ImageEnhance = None
from rich.console import Console, Group
from rich.live import Live
from rich.text import Text
from rich.align import Align
from rich.panel import Panel
from rich import box

from .main import scan_project_and_report, BANNER

# ───────────────────────── CONFIG ─────────────────────────
HERE = Path(__file__).resolve().parent

BUST_CANDIDATES = [
    HERE / "vulnledger_bust.jpeg",
    HERE / "assets" / "vulnledger_bust.jpeg",
    Path.cwd() / "vulnledger_bust.jpeg",
    Path.home() / ".vulnledger" / "vulnledger_bust.jpeg",
    Path("/usr/local/share/vulnledger/vulnledger_bust.jpeg"),
    Path("/opt/vulnledger/vulnledger_bust.jpeg"),
    Path.home() / "Downloads" / "_.jpeg",
]


def _find_bust_image():
    for c in BUST_CANDIDATES:
        if c.exists():
            return c
    return None


BUST_IMAGE = _find_bust_image()
console = Console()

MARQUEE_PHRASE = "VULNLEDGER"
MARQUEE_GAP = 6
HOLE_TOP_FRAC = 0.34
HOLE_BOT_FRAC = 0.55
COLOR_PRIMARY = (0, 255, 200)
COLOR_DIM = (0, 180, 145)
COLOR_ACCENT = (255, 46, 136)
COLOR_WARN = (254, 188, 46)
COLOR_OK = (40, 200, 64)
COLOR_ERR = (255, 95, 87)
COLOR_MUTED = (74, 82, 96)

SPLASH_SECONDS = 3.5


# ───────────────────────── IMAGE RENDERING ─────────────────────────
def _ansi(rgb, bg=False):
    pre = 48 if bg else 38
    return f"\033[{pre};2;{rgb[0]};{rgb[1]};{rgb[2]}m"


def _render_halfblocks(img, width):
    img = img.convert("RGB")
    w, h = img.size
    target_h = max(2, (h * width) // w)
    if target_h % 2:
        target_h += 1
    img = img.resize((width, target_h), Image.LANCZOS)
    img = ImageEnhance.Contrast(img).enhance(1.15)
    img = ImageEnhance.Brightness(img).enhance(0.95)
    px = img.load()
    lines = []
    for y in range(0, target_h, 2):
        buf = []
        for x in range(width):
            top = px[x, y]
            bot = px[x, y + 1] if y + 1 < target_h else (0, 0, 0)
            buf.append(_ansi(top, bg=False) + _ansi(bot, bg=True) + "\u2580")
        buf.append("\033[0m")
        lines.append("".join(buf))
    return lines


def render_bust_segments(width):
    if BUST_IMAGE is None or Image is None:
        return [], []
    img = Image.open(str(BUST_IMAGE)).convert("RGB")
    w_h, h_h = img.size
    hole_top_px = int(h_h * HOLE_TOP_FRAC)
    hole_bot_px = int(h_h * HOLE_BOT_FRAC)
    top_img = img.crop((0, 0, w_h, hole_top_px))
    bot_img = img.crop((0, hole_bot_px, w_h, h_h))
    return _render_halfblocks(top_img, width), _render_halfblocks(bot_img, width)


# ───────────────────────── MARQUEE TEXT ─────────────────────────
def _marquee_line(phrase, frame, width, gap=MARQUEE_GAP):
    unit = phrase + " " * gap
    unit_w = len(unit)
    offset = frame % unit_w
    need = width + unit_w * 2
    full = (unit * (need // unit_w + 2))[:need]
    return "".join(full[(offset + i) % len(full)] for i in range(width))


def _glow(text, rgb=COLOR_PRIMARY, bold=True):
    return (
        ("\033[1m" if bold else "")
        + _ansi(rgb, bg=False)
        + _ansi((0, 0, 0), bg=True)
        + text
        + "\033[0m"
    )


# ───────────────────────── VISUAL FRAMES ─────────────────────────
def _build_splash_frame(top_lines, bot_lines, frame, img_width, status_msg):
    parts = []
    for ln in top_lines:
        parts.append(Text.from_ansi(ln))
    line1 = _marquee_line(MARQUEE_PHRASE, frame, img_width)
    line2 = _marquee_line(MARQUEE_PHRASE, frame + (img_width // 2), img_width)
    parts.append(Text.from_ansi(_glow(line1, COLOR_PRIMARY)))
    parts.append(Text.from_ansi(_glow(line2, COLOR_DIM, bold=False)))
    for ln in bot_lines:
        parts.append(Text.from_ansi(ln))
    parts.append(Text(" "))
    parts.append(Text.from_ansi(
        f"\033[38;2;{COLOR_PRIMARY[0]};{COLOR_PRIMARY[1]};{COLOR_PRIMARY[2]}m\uff25 "
        f"\033[38;2;{COLOR_MUTED[0]};{COLOR_MUTED[1]};{COLOR_MUTED[2]}m{status_msg}"
        f"\033[0m"
    ))
    return Group(*parts)


def _build_input_frame(top_lines, bot_lines, frame, img_width, path_so_far, cursor_visible):
    parts = []
    for ln in top_lines:
        parts.append(Text.from_ansi(ln))
    line1 = _marquee_line(MARQUEE_PHRASE, frame, img_width)
    parts.append(Text.from_ansi(_glow(line1, COLOR_PRIMARY)))
    for ln in bot_lines:
        parts.append(Text.from_ansi(ln))
    parts.append(Text(" "))
    parts.append(Text.from_ansi(
        f"\033[38;2;{COLOR_PRIMARY[0]};{COLOR_PRIMARY[1]};{COLOR_PRIMARY[2]}m\uff25 "
        f"\033[1m\033[38;2;{COLOR_PRIMARY[0]};{COLOR_PRIMARY[1]};{COLOR_PRIMARY[2]}m"
        f"ENTER PROJECT PATH TO SCAN"
        f"\033[0m"
    ))
    parts.append(Text(" "))
    cursor = "\u2588" if cursor_visible else " "
    prompt_line = (
        f"\033[48;2;10;13;18m\033[38;2;{COLOR_PRIMARY[0]};{COLOR_PRIMARY[1]};{COLOR_PRIMARY[2]}m \u276f \033[0m"
        f"\033[48;2;10;13;18m\033[38;2;230;237;243m {path_so_far}{cursor} \033[0m"
    )
    parts.append(Text.from_ansi(prompt_line))
    parts.append(Text(" "))
    parts.append(Text.from_ansi(
        f"\033[38;2;{COLOR_MUTED[0]};{COLOR_MUTED[1]};{COLOR_MUTED[2]}m"
        f"  Press ENTER to scan  \u00b7  ESC to clear  \u00b7  Ctrl+C to exit"
        f"\033[0m"
    ))
    return Group(*parts)


# ───────────────────────── SPLASH ANIMATION ─────────────────────────
def run_splash_animation(img_width):
    top_lines, bot_lines = render_bust_segments(img_width)
    if not top_lines and not bot_lines:
        top_lines = []
        bot_lines = []

    # Skip animation in non-TTY (piped, CI, tests)
    if not sys.stdin.isatty():
        return top_lines, bot_lines

    status_msgs = [
        "initializing vulnledger engine v1.0.0",
        "loading SBOM catalog (SPDX \u00b7 CycloneDX \u00b7 SWID)",
        "loading CVE/NVD & GHSA advisory feeds",
        "loading compliance rulesets (EU CRA \u00b7 NIST SSDF \u00b7 ISO 27001)",
        "ready \u2014 awaiting target",
    ]
    fps = 14
    total_frames = int(SPLASH_SECONDS * fps)
    with Live(console=console, refresh_per_second=fps, screen=True, transient=True) as live:
        for frame in range(total_frames):
            msg_idx = min(len(status_msgs) - 1, frame * len(status_msgs) // total_frames)
            content = _build_splash_frame(top_lines, bot_lines, frame, img_width, status_msgs[msg_idx])
            live.update(Align.center(content, vertical="middle"))
            time.sleep(1 / fps)
    return top_lines, bot_lines


# ───────────────────────── INPUT PHASE ─────────────────────────
def get_project_path(top_lines, bot_lines, img_width):
    if not sys.stdin.isatty() or termios is None:
        try:
            val = input().strip()
        except (EOFError, KeyboardInterrupt):
            val = ""
        return val

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)

    def restore():
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
        except Exception:
            pass

    import atexit
    atexit.register(restore)

    typed = []
    cursor_visible = True
    frame = 0
    fps = 14
    last_blink = time.time()
    blink_hz = 1.0

    try:
        tty.setraw(fd)
        with Live(console=console, refresh_per_second=fps, screen=True, transient=True) as live:
            while True:
                content = _build_input_frame(
                    top_lines, bot_lines, frame, img_width,
                    "".join(typed), cursor_visible
                )
                live.update(Align.center(content, vertical="middle"))

                r, _, _ = select.select([sys.stdin], [], [], 1 / fps)
                if r:
                    ch = sys.stdin.read(1)
                    if ch == "\x03":
                        raise KeyboardInterrupt
                    if ch in ("\r", "\n"):
                        break
                    if ch == "\x1b":
                        # Consume full escape sequence (arrows, mouse scroll, etc.)
                        r2, _, _ = select.select([sys.stdin], [], [], 0.02)
                        if r2:
                            nxt = sys.stdin.read(1)
                            if nxt == "[":
                                seq = "["
                                while True:
                                    r3, _, _ = select.select([sys.stdin], [], [], 0.01)
                                    if not r3:
                                        break
                                    c = sys.stdin.read(1)
                                    seq += c
                                    if ord(c) >= 0x40 and ord(c) <= 0x7E:
                                        break
                            elif nxt == "O":
                                r3, _, _ = select.select([sys.stdin], [], [], 0.01)
                                if r3:
                                    sys.stdin.read(1)
                        # Ignore all escape sequences
                        continue
                    if ch in ("\x7f", "\x08"):
                        if typed:
                            typed.pop()
                        continue
                    if ch == "\x15":
                        typed = []
                        continue
                    if ch.isprintable():
                        typed.append(ch)

                now = time.time()
                if now - last_blink > 1.0 / blink_hz:
                    cursor_visible = not cursor_visible
                    last_blink = now

                frame += 1
    finally:
        restore()
        atexit.unregister(restore)

    return "".join(typed).strip()


# ───────────────────────── MAIN INTERACTIVE LOOP ─────────────────────────
def interactive_mode():
    img_width = min(max(40, console.width - 6), 70)
    console.clear()

    top_lines, bot_lines = run_splash_animation(img_width)

    while True:
        path = get_project_path(top_lines, bot_lines, img_width)

        if not path:
            console.print("\n[dim]No path provided. Exiting.[/]\n")
            break

        if path.lower() in ("exit", "quit", "q"):
            break

        if not Path(path).exists():
            console.print(f"\n[red]Error: path '{path}' does not exist.[/]\n")
            console.print("  [1] Try again    [2] Exit")
            try:
                c = input().strip()
            except (EOFError, KeyboardInterrupt):
                break
            if c != "1":
                break
            continue

        console.print()
        scan_project_and_report(path)

        console.print()
        console.print(Panel.fit(
            "  [1] [bold]Scan another[/]    [2] [bold]Exit[/]  [dim](default)[/]\n"
            "\n"
            "[bold cyan]> [/]",
            title="[bold]What now?[/]",
            box=box.ROUNDED,
            border_style="cyan",
            padding=(1, 2),
        ))
        try:
            choice = input().strip()
        except (EOFError, KeyboardInterrupt):
            break
        if choice != "1":
            break

    console.print("\n[dim]Goodbye![/]\n")
