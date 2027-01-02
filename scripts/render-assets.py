#!/usr/bin/env python3
"""Render Noctegis documentation graphics from real CLI transcripts.

Sources:
  docs/assets/transcripts/terminal.txt      captured output of the CI-built CLI
  docs/assets/transcripts/audit-tamper.txt  captured audit verify + tamper failure

Outputs (in docs/assets/):
  banner.{svg,png}          project banner
  architecture.{svg,png}    shipped Phase 1 vs. roadmap diagram
  terminal-demo.{svg,png}   real CLI session rendered as a terminal window
  audit-tamper.{svg,png}    real audit verify + tamper detection session
  social-preview.png        1280x640 GitHub social preview

Requires rsvg-convert (librsvg) for PNG output; SVG files are written regardless.
"""

from __future__ import annotations

import argparse
import html
import re
import shutil
import subprocess
from pathlib import Path

SANS = "Noto Sans, Liberation Sans, DejaVu Sans, sans-serif"
MONO = "JetBrainsMono Nerd Font, JetBrains Mono, Liberation Mono, monospace"

# Palette
BG = "#060B14"
INK = "#F2F7FF"
TEXT = "#D7E2F1"
MUTED = "#93A7C2"
DIM = "#6C819E"
LABEL = "#7FA7C9"
CYAN = "#5CE1E6"
GREEN = "#5BE49B"
RED = "#FF8494"
AMBER = "#F6C177"
VIOLET = "#A5A0FF"
STROKE = "#22314A"
PANEL = "#0B1424"
CARD = "#0D1A2A"


def esc(s: str) -> str:
    return html.escape(s, quote=True)


def text(
    x: float,
    y: float,
    s: str,
    size: float = 16,
    fill: str = TEXT,
    weight: int = 400,
    anchor: str = "start",
    mono: bool = False,
    spacing: float | None = None,
    opacity: float | None = None,
) -> str:
    attrs = [
        f'x="{x}"',
        f'y="{y}"',
        f'font-family="{MONO if mono else SANS}"',
        f'font-size="{size}"',
        f'fill="{fill}"',
        f'font-weight="{weight}"',
        f'text-anchor="{anchor}"',
    ]
    if spacing is not None:
        attrs.append(f'letter-spacing="{spacing}"')
    if opacity is not None:
        attrs.append(f'opacity="{opacity}"')
    return f"<text {' '.join(attrs)}>{esc(s)}</text>"


def pill(x: float, y: float, label: str, fg: str, bg: str, border: str, size: float = 11) -> tuple[str, float]:
    w = len(label) * size * 0.62 + 22
    h = size + 12
    svg = (
        f'<rect x="{x}" y="{y}" width="{w:.1f}" height="{h:.1f}" rx="5" fill="{bg}" stroke="{border}"/>'
        + text(x + 11, y + size + 2.5, label, size=size, fill=fg, weight=700, mono=True, spacing=0.4)
    )
    return svg, w


def mark(x: float, y: float, scale: float) -> str:
    """The Noctegis emblem: a shield with an N-shaped mesh inside."""
    return f"""<g transform="translate({x} {y}) scale({scale})">
  <path d="M120 4 L220 42 V118 C220 180 176 222 120 250 C64 222 20 180 20 118 V42 Z" fill="url(#shieldFill)" stroke="url(#shieldStroke)" stroke-width="3.5"/>
  <path d="M120 24 L200 54 V116 C200 168 164 204 120 228 C76 204 40 168 40 116 V54 Z" fill="none" stroke="#1E3A58" stroke-width="2"/>
  <path d="M88 176 L88 82 L152 176 L152 82" fill="none" stroke="url(#shieldStroke)" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="88" cy="82" r="7.5" fill="#071120" stroke="{CYAN}" stroke-width="3"/>
  <circle cx="88" cy="176" r="7.5" fill="#071120" stroke="{CYAN}" stroke-width="3"/>
  <circle cx="152" cy="176" r="7.5" fill="#071120" stroke="{VIOLET}" stroke-width="3"/>
  <circle cx="152" cy="82" r="7.5" fill="#071120" stroke="{VIOLET}" stroke-width="3"/>
</g>"""


MARK_DEFS = f"""
<linearGradient id="shieldFill" x1="0" y1="0" x2="1" y2="1">
  <stop offset="0" stop-color="#122A44"/>
  <stop offset="1" stop-color="#08121F"/>
</linearGradient>
<linearGradient id="shieldStroke" x1="0" y1="0" x2="1" y2="1">
  <stop offset="0" stop-color="{CYAN}"/>
  <stop offset="1" stop-color="{VIOLET}"/>
</linearGradient>
<linearGradient id="bgGrad" x1="0" y1="0" x2="1" y2="1">
  <stop offset="0" stop-color="#081120"/>
  <stop offset="0.55" stop-color="#060C17"/>
  <stop offset="1" stop-color="#0A0F1E"/>
</linearGradient>
<radialGradient id="glow" cx="0.5" cy="0.5" r="0.5">
  <stop offset="0" stop-color="{CYAN}" stop-opacity="0.16"/>
  <stop offset="1" stop-color="{CYAN}" stop-opacity="0"/>
</radialGradient>
<linearGradient id="textGrad" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#FFFFFF"/>
  <stop offset="1" stop-color="#C6E8FF"/>
</linearGradient>
<linearGradient id="barGrad" x1="0" y1="0" x2="1" y2="0">
  <stop offset="0" stop-color="{CYAN}"/>
  <stop offset="1" stop-color="{VIOLET}"/>
</linearGradient>
"""


def mesh(nodes: list[tuple[float, float]], edges: list[tuple[int, int]]) -> str:
    out = []
    for a, b in edges:
        x1, y1 = nodes[a]
        x2, y2 = nodes[b]
        out.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#1D3350" stroke-width="1" opacity="0.65"/>')
    for i, (x, y) in enumerate(nodes):
        color = CYAN if i % 3 == 0 else VIOLET if i % 3 == 1 else "#2E4A6A"
        out.append(f'<circle cx="{x}" cy="{y}" r="2.3" fill="{color}" opacity="0.55"/>')
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------


def make_banner() -> str:
    w, h = 1600, 460
    nodes = [
        (1120, 70), (1240, 128), (1380, 62), (1510, 130), (1180, 230),
        (1330, 214), (1470, 262), (1560, 356), (1370, 372), (1210, 330),
        (1100, 390), (1270, 430), (430, 60), (250, 40), (1320, 320),
    ]
    edges = [
        (0, 1), (1, 2), (2, 3), (1, 4), (2, 5), (4, 5), (5, 6), (6, 3),
        (4, 9), (5, 8), (6, 7), (8, 7), (9, 8), (9, 10), (8, 11), (10, 11),
        (12, 13), (0, 6), (13, 12), (12, 0), (14, 5), (14, 8),
    ]
    chips = [
        ("PHASE 1 ALPHA · v0.1.0-alpha.2", AMBER, "#1A1509", "#5A4520"),
        ("LINUX · RUST 1.85+ · APACHE-2.0", CYAN, "#081A1F", "#1E4B55"),
        ("SBOM · REPRODUCIBLE BUILDS", VIOLET, "#11112A", "#38386B"),
    ]
    chip_svg = []
    x = 432
    for label, fg, bg, border in chips:
        p, pw = pill(x, 356, label, fg, bg, border, size=13.5)
        chip_svg.append(p)
        x += pw + 14

    body = f"""
<rect width="{w}" height="{h}" rx="28" fill="url(#bgGrad)"/>
<circle cx="230" cy="230" r="270" fill="url(#glow)"/>
<rect x="1" y="1" width="{w - 2}" height="{h - 2}" rx="27" fill="none" stroke="{STROKE}"/>
{mesh(nodes, edges)}
{mark(86, 86, 1.12)}
{text(432, 208, "NOCTEGIS", size=92, fill="url(#textGrad)", weight=800, spacing=10)}
{text(434, 262, "Sovereign Zero-Trust & Anti-Surveillance Security Mesh", size=26, fill="#BFD2E8", weight=500)}
<rect x="434" y="286" width="86" height="4" rx="2" fill="url(#barGrad)"/>
{text(434, 324, "One shield for the individual — and for critical national infrastructure.", size=18, fill=MUTED)}
{''.join(chip_svg)}
"""
    return svg_wrap(w, h, MARK_DEFS, body)


# ---------------------------------------------------------------------------
# Architecture
# ---------------------------------------------------------------------------


def panel(
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    lines: list[tuple[str, str]],
    pill_label: str | None = None,
    pill_colors: tuple[str, str, str] | None = None,
    accent: str | None = None,
    title_size: float = 19,
    line_size: float = 13.5,
    line_step: float = 21.5,
    rx: float = 14,
) -> str:
    out = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{CARD}" stroke="#2A3B56"/>']
    if accent:
        out.append(f'<rect x="{x}" y="{y + 16}" width="4" height="{h - 32}" rx="2" fill="{accent}"/>')
    if pill_label and pill_colors:
        p, _ = pill(x + 18, y + 14, pill_label, *pill_colors)
        out.append(p)
        title_y = y + 62
    else:
        title_y = y + 40
    out.append(text(x + 18, title_y, title, size=title_size, fill=INK, weight=700))
    out.append(f'<line x1="{x + 18}" y1="{title_y + 12}" x2="{x + w - 18}" y2="{title_y + 12}" stroke="#1E2D45" stroke-width="1"/>')
    cy = title_y + 34
    for line, color in lines:
        out.append(text(x + 18, cy, line, size=line_size, fill=color))
        cy += line_step
    return "\n".join(out)


def make_architecture() -> str:
    w, h = 1640, 1020
    out = [f'<rect width="{w}" height="{h}" rx="24" fill="{BG}"/>']
    out.append(f'<rect x="1" y="1" width="{w - 2}" height="{h - 2}" rx="23" fill="none" stroke="{STROKE}"/>')

    # Background mesh, very subtle.
    nodes = [(40, 500), (120, 740), (1560, 720), (1600, 420), (1500, 120), (90, 120), (820, 40), (260, 60)]
    edges = [(0, 1), (4, 5), (4, 3), (3, 2), (2, 1), (6, 4), (6, 5), (7, 5), (0, 5)]
    out.append(f'<g opacity="0.35">{mesh(nodes, edges)}</g>')

    out.append(text(56, 64, "Noctegis architecture & honest status", size=34, fill=INK, weight=800))
    out.append(text(56, 96, "Phase 1 alpha is a narrow, unprivileged Linux endpoint. Items below the divider are design-stage, not shipped code.", size=16.5, fill=MUTED))

    # Legend
    legend = [
        (1096, GREEN, "Implemented, tested"),
        (1296, AMBER, "Partial / next"),
        (1456, "#6F86A6", "Planned / research"),
    ]
    for lx, color, label in legend:
        out.append(f'<circle cx="{lx}" cy="54" r="5.5" fill="{color}"/>')
        out.append(text(lx + 14, 59, label, size=14.5, fill=TEXT))

    # Machine boundary
    out.append(f'<rect x="56" y="130" width="1060" height="588" rx="20" fill="#08101D" stroke="#2A3D5C" stroke-width="1.5" stroke-dasharray="7 6"/>')
    out.append(text(82, 164, "YOUR LINUX MACHINE · UNPRIVILEGED USER", size=13.5, fill=LABEL, mono=True, spacing=1.2))

    # Apps box
    out.append(f'<rect x="82" y="200" width="212" height="232" rx="14" fill="{CARD}" stroke="#2A3B56"/>')
    out.append(text(102, 236, "Apps & tools", size=19, fill=INK, weight=700))
    for i, item in enumerate(["browsers", "CLI tools", "local AI agents"]):
        out.append(f'<circle cx="106" cy="{266 + i * 26}" r="2.5" fill="{CYAN}"/>')
        out.append(text(118, 271 + i * 26, item, size=14.5, fill=TEXT))
    out.append(text(102, 356, "Phase 1: opt-in", size=13, fill=AMBER, weight=700, mono=True))
    out.append(text(102, 380, "HTTP(S)_PROXY only", size=13, fill=MUTED, mono=True))
    out.append(text(102, 404, "apps can bypass it", size=13, fill=DIM, mono=True))

    # Arrow apps -> firewall
    out.append(f'<line x1="294" y1="300" x2="348" y2="300" stroke="{CYAN}" stroke-width="2.5" marker-end="url(#arrowCyan)"/>')

    # Firewall
    out.append(panel(
        360, 194, 392, 244,
        "Egress firewall proxy",
        [
            ("HTTP/CONNECT proxy · 127.0.0.1:8787", TEXT),
            ("58-entry telemetry catalog, allow/deny", TEXT),
            ("outbound secret DLP (plain HTTP)", TEXT),
            ("max 256 connections · fail-closed audit", TEXT),
            ("loopback-only unless explicitly allowed", TEXT),
            ("not kernel-wide · HTTPS host-level only", AMBER),
        ],
        pill_label="PHASE 1 · IMPLEMENTED", pill_colors=(GREEN, "#0A2016", "#1E5138"),
        accent=GREEN, line_size=14, line_step=24.5,
    ))

    # Network destinations
    out.append(panel(
        1200, 194, 384, 244,
        "Network destinations",
        [
            ("allowed hosts: forwarded per policy", TEXT),
            ("catalog match: 403 X-Noctegis-Decision", TEXT),
            ("HTTPS CONNECT: host-level only, no MITM", TEXT),
            ("loopback/private/metadata: design #87", AMBER),
            ("DNS / QUIC policy: not yet", DIM),
            ("unauthenticated loopback proxy", AMBER),
        ],
        pill_label="PARTIAL · COOPERATIVE", pill_colors=(AMBER, "#1B1408", "#5C4620"),
        accent=AMBER, line_size=14, line_step=24.5,
    ))

    # Arrow firewall -> network
    out.append(f'<line x1="758" y1="292" x2="1194" y2="292" stroke="{GREEN}" stroke-width="2.5" stroke-dasharray="7 5" marker-end="url(#arrowGreen)"/>')
    out.append(text(974, 278, "allowed requests only", size=13, fill=GREEN, mono=True, anchor="middle"))
    out.append(text(974, 324, "telemetry → DENY at the proxy", size=13, fill=RED, mono=True, anchor="middle"))

    # Second row: decoy, sandbox, audit
    out.append(panel(
        82, 452, 300, 202,
        "Decoy identity broker",
        [
            ("HMAC-SHA256 · per app + kind", TEXT),
            ("MAC · UUID · disk · GPU · canvas", TEXT),
            ("24h epoch rotation · 0600 socket", TEXT),
            ("issuance audited without values", TEXT),
            ("app/kernel injection → Phase 2", AMBER),
        ],
        pill_label="PHASE 1 · IMPLEMENTED", pill_colors=(GREEN, "#0A2016", "#1E5138"),
        accent=GREEN, title_size=18.5, line_size=13.2,
    ))
    out.append(panel(
        408, 452, 310, 202,
        "Agent sandbox runner",
        [
            ("user + network namespaces", TEXT),
            ("Landlock filesystem allowlist", TEXT),
            ("cleared env · rlimits · timeout", TEXT),
            ("fails closed without Landlock", TEXT),
            ("VM · seccomp · mem cap → Phase 3", AMBER),
        ],
        pill_label="PHASE 1 · IMPLEMENTED", pill_colors=(GREEN, "#0A2016", "#1E5138"),
        accent=GREEN, title_size=18.5, line_size=13.2,
    ))
    out.append(panel(
        744, 452, 324, 202,
        "Tamper-evident audit log",
        [
            ("audit.jsonl · flock · single write", TEXT),
            ("HMAC-SHA256 hash chain seq/hash", TEXT),
            ("noctegis audit verify [--from N]", TEXT),
            ("metadata only · key stays on host", TEXT),
            ("rotation + external anchor → Phase 2", AMBER),
        ],
        pill_label="PHASE 1 · IMPLEMENTED", pill_colors=(GREEN, "#0A2016", "#1E5138"),
        accent=GREEN, title_size=18.5, line_size=13.2,
    ))

    # Firewall -> audit event route
    out.append(f'<polyline points="752,408 906,408 906,450" fill="none" stroke="#3E5A7A" stroke-width="1.8" stroke-dasharray="4 4" marker-end="url(#arrowSlate)"/>')
    out.append(text(824, 400, "events", size=12, fill=DIM, mono=True, anchor="middle"))

    # Bus from decoy + sandbox + audit (all writers)
    out.append(f'<line x1="232" y1="654" x2="232" y2="672" stroke="#3E5A7A" stroke-width="1.8"/>')
    out.append(f'<line x1="563" y1="654" x2="563" y2="672" stroke="#3E5A7A" stroke-width="1.8"/>')
    out.append(f'<line x1="906" y1="654" x2="906" y2="672" stroke="#3E5A7A" stroke-width="1.8"/>')
    out.append(f'<line x1="232" y1="672" x2="906" y2="672" stroke="#3E5A7A" stroke-width="1.8"/>')
    out.append(text(569, 692, "metadata-only events → audit.jsonl", size=12, fill=DIM, mono=True, anchor="middle"))

    # Roadmap
    out.append(text(56, 756, "ROADMAP — WHAT COMES NEXT", size=14, fill=LABEL, mono=True, spacing=1.6))

    roadmap = [
        (
            "Phase 2 · Endpoint hardening", "NEXT", (AMBER, "#1B1408", "#5C4620"),
            [
                ("TPM-sealed keys · peer-credential broker", TEXT),
                ("kernel / cgroup egress enforcement", TEXT),
                ("real decoy delivery (namespaces / eBPF)", TEXT),
                ("seccomp · memory limit · cgroup kill", TEXT),
                ("audit rotation + external anchoring", TEXT),
                ("signed releases · SLSA provenance", TEXT),
            ],
        ),
        (
            "Phase 3 · Agent containment", "PLANNED", ("#A9BCD4", "#111A29", "#2C3E58"),
            [
                ("Firecracker microVM / Wasm backends", TEXT),
                ("MCP + tool-call capability mediation", TEXT),
                ("TPM 2.0 measured boot + remote attestation", TEXT),
                ("AMD SEV-SNP · Intel TDX · ARM CCA", TEXT),
                ("hybrid post-quantum (ML-KEM, ML-DSA)", TEXT),
                ("attestation-gated mesh channels", TEXT),
            ],
        ),
        (
            "Phase 4 · Critical infrastructure", "PLANNED · DESIGN-STAGE", ("#A9BCD4", "#111A29", "#2C3E58"),
            [
                ("banking fraud + deepfake-resistant auth", TEXT),
                ("OT/SCADA passive-first guardrails", TEXT),
                ("formal spec + refinement proof", TEXT),
                ("hardware-in-the-loop testbeds", TEXT),
                ("sector co-maintainers + testbed partners", TEXT),
                ("no inline write control before assessment", AMBER),
            ],
        ),
        (
            "Phase 5 · Adversarial engine", "RESEARCH", ("#A9BCD4", "#111A29", "#2C3E58"),
            [
                ("continuous automated red-teaming", TEXT),
                ("zero-knowledge federated threat intel", TEXT),
                ("poisoning-resistant sharing", TEXT),
                ("no code before cryptography review", AMBER),
                ("open design discussion first", MUTED),
            ],
        ),
    ]
    card_w, gap, cy = 370, 16, 770
    for idx, (title, label, colors, lines) in enumerate(roadmap):
        cx = 56 + idx * (card_w + gap)
        out.append(f'<rect x="{cx}" y="{cy}" width="{card_w}" height="214" rx="14" fill="#0A1322" stroke="#22314A"/>')
        p, _ = pill(cx + 18, cy + 14, label, *colors)
        out.append(p)
        out.append(text(cx + 18, cy + 62, title, size=18, fill=INK, weight=700))
        out.append(f'<line x1="{cx + 18}" y1="{cy + 74}" x2="{cx + card_w - 18}" y2="{cy + 74}" stroke="#1E2D45" stroke-width="1"/>')
        for j, (line, color) in enumerate(lines):
            out.append(text(cx + 18, cy + 98 + j * 21.5, line, size=13.2, fill=color))

    defs = MARK_DEFS + f"""
<marker id="arrowCyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
  <path d="M0 1 L9 5 L0 9 Z" fill="{CYAN}"/>
</marker>
<marker id="arrowGreen" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto">
  <path d="M0 1 L9 5 L0 9 Z" fill="{GREEN}"/>
</marker>
<marker id="arrowSlate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
  <path d="M0 1 L9 5 L0 9 Z" fill="#3E5A7A"/>
</marker>
"""
    return svg_wrap(w, h, defs, "\n".join(out))


# ---------------------------------------------------------------------------
# Terminal renderer
# ---------------------------------------------------------------------------


def categorize(line: str) -> str:
    if line.startswith("$ "):
        return "cmd"
    if line.startswith("noctegis: error:"):
        return "error"
    if line.startswith("DENY"):
        return "deny"
    if line.startswith("ALLOW"):
        return "allow"
    if line.startswith("audit verify: OK"):
        return "verify_ok"
    if line.startswith("exit: "):
        return "exit"
    if line.startswith("  "):
        return "indent"
    if re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", line):
        return "mac"
    return "plain"


def split_colon(line: str) -> tuple[str, str] | None:
    idx = line.find(": ")
    if idx < 0:
        return None
    return line[: idx + 1], line[idx + 2 :]


def colorize(orig: str, chunk: str, first: bool, cat: str) -> list[tuple[str, str, int]]:
    """Return (text, fill, weight) spans for one rendered row."""
    if cat == "cmd":
        if first and len(chunk) >= 2:
            return [("$", CYAN, 700), (" ", TEXT, 400), (chunk[2:], "#F4F8FD", 400)]
        return [(chunk, "#F4F8FD", 400)]
    if cat == "error":
        return [(chunk, RED, 400)]
    if cat == "deny":
        if first and chunk.startswith("DENY"):
            return [("DENY", RED, 700), (chunk[4:], TEXT, 400)]
        return [(chunk, TEXT, 400)]
    if cat == "allow":
        if first and chunk.startswith("ALLOW"):
            return [("ALLOW", GREEN, 700), (chunk[5:], TEXT, 400)]
        return [(chunk, TEXT, 400)]
    if cat == "verify_ok":
        if first and chunk.startswith("audit verify:"):
            return [("audit verify:", "#F4F8FD", 700), (chunk[13:], GREEN, 700)]
        return [(chunk, GREEN, 700)]
    if cat == "exit":
        if first:
            color = GREEN if chunk.strip() == "exit: 0" else AMBER
            return [(chunk, color, 600)]
        return [(chunk, AMBER, 600)]
    if cat == "mac":
        return [(chunk, CYAN, 400)]
    if cat == "indent":
        if not first:
            label = orig.strip().split(":", 1)[0]
            return [(chunk, MUTED if label == "scope" else TEXT, 400)]
        colon = split_colon(chunk)
        if not colon:
            return [(chunk, MUTED, 400)]
        label, value = colon
        label_clean = label.strip()
        spans: list[tuple[str, str, int]] = [(label + " ", LABEL, 400)]
        if value.startswith("OK"):
            spans.append(("OK", GREEN, 700))
            spans.append((value[2:], TEXT, 400))
        elif label_clean == "result" and "all checks passed" in value:
            spans.append((value, GREEN, 700))
        elif label_clean == "scope":
            spans.append((value, MUTED, 400))
        elif label_clean == "head":
            spans.append((value, CYAN, 400))
        else:
            spans.append((value, TEXT, 400))
        return spans
    # plain
    if first and orig == "Noctegis doctor":
        return [(chunk, INK, 700)]
    if first:
        colon = split_colon(orig)
        if colon and orig.split(":", 1)[0] in {
            "Noctegis home", "policy", "master key", "Keep master.key private", "Next",
        }:
            label, value = colon
            if chunk.startswith(label):
                rest = chunk[len(label):]
                return [(label, LABEL, 400), (rest, TEXT, 400)]
    if "Permission denied" in chunk:
        before, _, after = chunk.partition("Permission denied")
        spans = []
        if before:
            spans.append((before, TEXT, 400))
        spans.append(("Permission denied", RED, 400))
        if after:
            spans.append((after, TEXT, 400))
        return spans
    return [(chunk, TEXT, 400)]


def wrap_chunks(line: str, cols: int) -> list[str]:
    """Wrap like a terminal with soft word breaks (prefer spaces over mid-word)."""
    if len(line) <= cols:
        return [line]
    chunks: list[str] = []
    remaining = line
    while len(remaining) > cols:
        cut = remaining.rfind(" ", 0, cols + 1)
        if cut <= 0:
            cut = cols
        chunks.append(remaining[:cut].rstrip())
        rest = remaining[cut:]
        remaining = rest.lstrip(" ") if rest.startswith(" ") else rest
    if remaining:
        chunks.append(remaining)
    return chunks


def terminal_svg(
    transcript: str,
    title: str,
    right_label: str,
    cols: int = 104,
    font_size: float = 14.5,
    line_height: float = 22.0,
    width: float = 1000,
    x_pad: float = 28,
    chrome: float = 46,
) -> str:
    raw_lines = transcript.rstrip("\n").split("\n")
    rows: list[tuple[str | None, list[tuple[str, str, int]]]] = []
    for line in raw_lines:
        if line == "":
            rows.append((None, []))
            continue
        cat = categorize(line)
        for i, chunk in enumerate(wrap_chunks(line, cols)):
            spans = colorize(line, chunk, i == 0, cat)
            rows.append((chunk, spans))

    body_top = chrome + 18
    height = int(body_top + len(rows) * line_height + 18)
    out = [
        f'<rect x="0.5" y="0.5" width="{width - 1}" height="{height - 1}" rx="16" fill="url(#tbg)" stroke="#24344D"/>',
        f'<path d="M16 0.5 H{width - 16} A15.5 15.5 0 0 1 {width - 0.5} 16 V{chrome} H0.5 V16 A15.5 15.5 0 0 1 16 0.5 Z" fill="#0D1526"/>',
        f'<line x1="0.5" y1="{chrome}" x2="{width - 0.5}" y2="{chrome}" stroke="#1C2A42"/>',
        f'<circle cx="26" cy="23.5" r="5.5" fill="#FF5F57"/>',
        f'<circle cx="48" cy="23.5" r="5.5" fill="#FEBC2E"/>',
        f'<circle cx="70" cy="23.5" r="5.5" fill="#28C840"/>',
        text(92, 28, title, size=13, fill=MUTED, mono=True),
        text(width - 24, 28, right_label, size=12.5, fill=DIM, mono=True, anchor="end"),
    ]
    for idx, (_chunk, spans) in enumerate(rows):
        if not spans:
            continue
        y = body_top + font_size + idx * line_height
        ts = "".join(
            f'<tspan fill="{fill}" font-weight="{weight}">{esc(t)}</tspan>'
            for t, fill, weight in spans
            if t
        )
        out.append(
            f'<text x="{x_pad}" y="{y:.1f}" font-family="{MONO}" font-size="{font_size}" xml:space="preserve">{ts}</text>'
        )
    defs = f"""
<linearGradient id="tbg" x1="0" y1="0" x2="0" y2="1">
  <stop offset="0" stop-color="#0A111F"/>
  <stop offset="1" stop-color="#070C16"/>
</linearGradient>
"""
    return svg_wrap(width, height, defs, "\n".join(out))


# ---------------------------------------------------------------------------
# Social preview
# ---------------------------------------------------------------------------


def make_social(terminal_transcript: str) -> str:
    w, h = 1280, 640
    out = [f'<rect width="{w}" height="{h}" fill="url(#bgGrad)"/>']
    nodes = [(980, 60), (1120, 110), (1220, 42), (1240, 190), (1090, 230), (970, 160), (660, 560), (520, 600)]
    edges = [(0, 1), (1, 2), (1, 3), (3, 4), (4, 5), (5, 0), (5, 1), (6, 7)]
    out.append(f'<g opacity="0.4">{mesh(nodes, edges)}</g>')

    out.append(mark(52, 40, 0.38))
    out.append(text(168, 96, "NOCTEGIS", size=58, fill="url(#textGrad)", weight=800, spacing=8))
    out.append(text(170, 130, "Sovereign Zero-Trust & Anti-Surveillance Security Mesh", size=18.5, fill="#B9CCE2", weight=500))

    # Right pill
    p, pw = pill(w - 70 - len("PHASE 1 ALPHA · v0.1.0-alpha.2") * 13 * 0.62 - 22, 58, "PHASE 1 ALPHA · v0.1.0-alpha.2", AMBER, "#1A1509", "#5A4520", size=13)
    out.append(p)

    bullets = [
        (CYAN, "Egress firewall", "blocks telemetry, inspects plain HTTP for secrets"),
        (VIOLET, "Per-app machine-ID decoys", "HMAC-derived MAC, UUID, disk, GPU, canvas"),
        (GREEN, "Sandboxed agent runner", "namespaces + Landlock, no network, fails closed"),
        (AMBER, "Tamper-evident audit", "HMAC-SHA256 hash chain, noctegis audit verify"),
    ]
    by = 228
    for color, head, sub in bullets:
        out.append(f'<rect x="60" y="{by - 14}" width="5" height="40" rx="2.5" fill="{color}"/>')
        out.append(text(80, by, head, size=20, fill=INK, weight=700))
        out.append(text(80, by + 24, sub, size=14.5, fill=MUTED))
        by += 68

    out.append(text(60, 545, "noctegis init  →  noctegis doctor  →  noctegis firewall serve", size=14, fill=LABEL, mono=True))
    out.append(text(60, 588, "github.com/rdxhemadri/noctegis", size=17, fill=INK, mono=True, weight=600))
    out.append(text(60, 614, "Linux · Rust 1.85+ · Apache-2.0 · reproducible builds + CycloneDX SBOM", size=13, fill=DIM))

    # Terminal card on the right with real captured lines.
    raw_lines = terminal_transcript.rstrip("\n").split("\n")
    wanted_prefixes = (
        "$ noctegis firewall check",
        "DENY ",
        "ALLOW ",
        "$ noctegis doctor",
        "Noctegis doctor",
        "  home permissions:",
        "  result: all checks passed",
        "$ noctegis audit verify",
        "audit verify: OK",
        "  events:",
        "  sequence: 1..4",
        "  head: ",
    )
    selected: list[str] = []
    for line in raw_lines:
        if line.startswith(wanted_prefixes):
            selected.append(line)
        if line.startswith("  result: all checks passed"):
            selected.append("")
            selected.append("$ noctegis agent run -- /bin/cat /etc/hostname")
            selected.append("cat: /etc/hostname: Permission denied")
    # Keep the card compact: drop the doctor summary header to save a row and cap lines.
    selected = [l for l in selected if l != "Noctegis doctor"]
    selected = selected[:15]

    fs, lh, cols = 11.8, 19.5, 74
    card_rows: list[list[tuple[str, str, int]] | None] = []
    for line in selected:
        if line == "":
            card_rows.append(None)
            continue
        cat = categorize(line)
        for i, chunk in enumerate(wrap_chunks(line, cols)):
            card_rows.append(colorize(line, chunk, i == 0, cat))

    cx, cy, cw = 656, 152, 568
    top_pad = 20
    ch = 36 + top_pad + fs + max(len(card_rows) - 1, 0) * lh + 18
    out.append(f'<rect x="{cx}" y="{cy}" width="{cw}" height="{ch:.1f}" rx="14" fill="#070C16" stroke="#24344D"/>')
    out.append(f'<path d="M{cx + 14} {cy} H{cx + cw - 14} A14 14 0 0 1 {cx + cw} {cy + 14} V{cy + 36} H{cx} V{cy + 14} A14 14 0 0 1 {cx + 14} {cy} Z" fill="#0D1526"/>')
    out.append(f'<line x1="{cx}" y1="{cy + 36}" x2="{cx + cw}" y2="{cy + 36}" stroke="#1C2A42"/>')
    for i, color in enumerate(["#FF5F57", "#FEBC2E", "#28C840"]):
        out.append(f'<circle cx="{cx + 22 + i * 18}" cy="{cy + 18}" r="4.5" fill="{color}"/>')
    out.append(text(cx + 82, cy + 22, "noctegis — real CLI output", size=12, fill=MUTED, mono=True))
    out.append(text(cx + cw - 16, cy + 22, "alpha.2", size=12, fill=DIM, mono=True, anchor="end"))

    tx, ty = cx + 20, cy + 36 + top_pad
    for row, spans in enumerate(card_rows):
        if spans is None:
            continue
        y = ty + fs + row * lh
        ts = "".join(
            f'<tspan fill="{fill}" font-weight="{weight}">{esc(t)}</tspan>'
            for t, fill, weight in spans
            if t
        )
        out.append(f'<text x="{tx}" y="{y:.1f}" font-family="{MONO}" font-size="{fs}" xml:space="preserve">{ts}</text>')
    return svg_wrap(w, h, MARK_DEFS, "\n".join(out))


def svg_wrap(w: float, h: float, defs: str, body: str) -> str:
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}">\n<defs>{defs}</defs>\n{body}\n</svg>\n'
    )


def render_png(svg_path: Path, png_path: Path, zoom: float) -> None:
    subprocess.run(
        ["rsvg-convert", "-z", str(zoom), str(svg_path), "-o", str(png_path)],
        check=True,
    )


def main() -> None:
    here = Path(__file__).resolve().parent
    root = here.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", default=str(root / "docs" / "assets"))
    parser.add_argument("--no-png", action="store_true")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    transcripts = out_dir / "transcripts"
    terminal_txt = (transcripts / "terminal.txt").read_text(encoding="utf-8")
    tamper_txt = (transcripts / "audit-tamper.txt").read_text(encoding="utf-8")

    assets: list[tuple[str, str, float]] = [
        ("banner.svg", make_banner(), 1.5),
        ("architecture.svg", make_architecture(), 1.5),
        (
            "terminal-demo.svg",
            terminal_svg(terminal_txt, "noctegis — real CLI session", "Linux · x86_64 · target/release/noctegis"),
            2.0,
        ),
        (
            "audit-tamper.svg",
            terminal_svg(tamper_txt, "noctegis — audit verify + tamper detection", "same log, one event modified"),
            2.0,
        ),
        ("social-preview.svg", make_social(terminal_txt), 1.0),
    ]

    have_rsvg = shutil.which("rsvg-convert") is not None and not args.no_png
    for name, svg, zoom in assets:
        svg_path = out_dir / name
        svg_path.write_text(svg, encoding="utf-8")
        print(f"wrote {svg_path.relative_to(root)}")
        if have_rsvg:
            png_path = out_dir / name.replace(".svg", ".png")
            render_png(svg_path, png_path, zoom)
            print(f"wrote {png_path.relative_to(root)}")
    if not have_rsvg and not args.no_png:
        print("rsvg-convert not found; skipped PNG rendering")


if __name__ == "__main__":
    main()
