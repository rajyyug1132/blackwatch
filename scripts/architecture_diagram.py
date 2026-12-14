# Rebuild: pip install cairocffi; needs fonts Anton, Lora, Inter, DejaVu Sans Mono.
# Usage: python scripts/architecture_diagram.py docs/architecture.png
"""BlackWatch architecture figure: editorial graph-paper style (cream paper, blueprint grid,
heavy condensed headline, monospace labels, charcoal ink, burnt-orange + slate-teal accents)."""
import math
import sys

import cairocffi as cairo

W, H = 2400, 1520
PAPER = (0.953, 0.933, 0.890)
GRID_MINOR = (0.894, 0.863, 0.796)
GRID_MAJOR = (0.847, 0.804, 0.722)
INK = (0.133, 0.133, 0.133)
INK2 = (0.38, 0.36, 0.33)
ORANGE = (0.761, 0.325, 0.106)
TEAL = (0.243, 0.431, 0.451)
CARD = (0.984, 0.972, 0.945)

HEAD, SERIF, MONO, SANS = "Anton", "Lora", "DejaVu Sans Mono", "Inter"

s = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H)
c = cairo.Context(s)


def rgb(col, a=1.0):
    c.set_source_rgba(*col, a)


def font(face, size, bold=False, italic=False):
    c.select_font_face(face, cairo.FONT_SLANT_ITALIC if italic else cairo.FONT_SLANT_NORMAL,
                       cairo.FONT_WEIGHT_BOLD if bold else cairo.FONT_WEIGHT_NORMAL)
    c.set_font_size(size)


def text(x, y, t, face=SANS, size=18, col=INK, bold=False, italic=False, anchor="l", spacing=0.0):
    font(face, size, bold, italic)
    rgb(col)
    if spacing:
        widths = [c.text_extents(ch)[4] + spacing for ch in t]
        total = sum(widths) - spacing
        x0 = x - total if anchor == "r" else x - total / 2 if anchor == "c" else x
        for ch, w in zip(t, widths):
            c.move_to(x0, y); c.show_text(ch); x0 += w
        return total
    w = c.text_extents(t)[4]
    x0 = x - w if anchor == "r" else x - w / 2 if anchor == "c" else x
    c.move_to(x0, y); c.show_text(t)
    return w


def wrap(t, face, size, maxw, bold=False):
    font(face, size, bold)
    out, line = [], ""
    for word in t.split():
        trial = (line + " " + word).strip()
        if c.text_extents(trial)[4] <= maxw:
            line = trial
        else:
            out.append(line); line = word
    if line:
        out.append(line)
    return out


# ---- paper + grid -------------------------------------------------------------
rgb(PAPER); c.paint()
c.set_line_width(1)
for x in range(0, W, 20):
    rgb(GRID_MAJOR if x % 100 == 0 else GRID_MINOR)
    c.set_line_width(1.2 if x % 100 == 0 else 0.6)
    c.move_to(x + .5, 0); c.line_to(x + .5, H); c.stroke()
for y in range(0, H, 20):
    rgb(GRID_MAJOR if y % 100 == 0 else GRID_MINOR)
    c.set_line_width(1.2 if y % 100 == 0 else 0.6)
    c.move_to(0, y + .5); c.line_to(W, y + .5); c.stroke()


def ticks(x, y, w, h, col=INK, L=14):
    rgb(col); c.set_line_width(2.5)
    for (px, py, dx, dy) in [(x, y, 1, 1), (x + w, y, -1, 1), (x, y + h, 1, -1), (x + w, y + h, -1, -1)]:
        c.move_to(px, py + dy * L); c.line_to(px, py); c.line_to(px + dx * L, py); c.stroke()


def box(x, y, w, h, num, title, lines, accent=INK, fill=CARD, tag=None):
    rgb(fill); c.rectangle(x, y, w, h); c.fill()
    rgb(accent); c.set_line_width(2); c.rectangle(x, y, w, h); c.stroke()
    ticks(x - 6, y - 6, w + 12, h + 12, accent)
    text(x + 18, y + 34, num, MONO, 15, accent, bold=True)
    text(x + 18 + c.text_extents(num)[4] + 10, y + 34, title, MONO, 18, INK, bold=True)
    rgb(accent, .5); c.set_line_width(1); c.move_to(x + 18, y + 48); c.line_to(x + w - 18, y + 48); c.stroke()
    yy = y + 78
    for ln in lines:
        mono = ln.startswith("`")
        ln = ln.strip("`")
        face, size = (MONO, 15) if mono else (SANS, 17)
        for part in wrap(ln, face, size, w - 36):
            text(x + 18, yy, part, face, size, INK2 if mono else INK)
            yy += 23
        yy += 4
    if tag:
        tw = (len(tag) * 9.2) + 20
        rgb(accent); c.rectangle(x + w - tw - 12, y - 14, tw, 26); c.fill()
        text(x + w - 12 - tw / 2, y + 4, tag, MONO, 14, PAPER, bold=True, anchor="c")


def arrow(pts, col=INK, dashed=False, width=2.6, head=True):
    rgb(col); c.set_line_width(width)
    c.set_dash([10, 7] if dashed else [])
    c.move_to(*pts[0])
    for p in pts[1:]:
        c.line_to(*p)
    c.stroke(); c.set_dash([])
    if head:
        (x1, y1), (x2, y2) = pts[-2], pts[-1]
        a = math.atan2(y2 - y1, x2 - x1)
        L = 16
        c.move_to(x2, y2)
        c.line_to(x2 - L * math.cos(a - .42), y2 - L * math.sin(a - .42))
        c.line_to(x2 - L * math.cos(a + .42), y2 - L * math.sin(a + .42))
        c.close_path(); c.fill()


def lane(y, label, sub, col):
    rgb(col); c.rectangle(80, y - 4, 10, 30); c.fill()
    text(104, y + 20, label, MONO, 20, col, bold=True, spacing=1.2)
    text(104 + 24 + c.text_extents(label)[4] + len(label) * 1.2, y + 20, sub, SERIF, 21, INK2, italic=True)


# ---- header ---------------------------------------------------------------------
text(80, 96, "FIG. 01  ·  SYSTEM ARCHITECTURE  ·  BLACKWATCH v0.2.1", MONO, 17, ORANGE, bold=True, spacing=2)
text(80, 196, "DETERMINISTIC FIRST. JUDGMENT SECOND.", HEAD, 92, INK)
text(82, 248, "Rules catch the Black October attack chains offline. A Claude skill triages the verified bundle.",
     SERIF, 27, INK2, italic=True)
text(82, 284, "No paid API calls anywhere in the loop, and a named human approves every action.", SERIF, 27, INK2,
     italic=True)

# proof stamp
sx, sy, sw, sh = 1830, 66, 490, 230
rgb(CARD); c.rectangle(sx, sy, sw, sh); c.fill()
rgb(ORANGE); c.set_line_width(3); c.rectangle(sx, sy, sw, sh); c.stroke()
c.set_line_width(1.2); c.rectangle(sx + 8, sy + 8, sw - 16, sh - 16); c.stroke()
text(sx + sw / 2, sy + 46, "PROOF  ·  pytest -q", MONO, 17, ORANGE, bold=True, anchor="c", spacing=2)
for i, (k, v) in enumerate([("61/61", "pytest passing"), ("0", "LLM SDK imports in rule_only"),
                            ("17/17", "bundle invariants")]):
    yy = sy + 104 + i * 46
    text(sx + 150, yy, k, HEAD, 40, INK, anchor="r")
    text(sx + 170, yy - 6, v, MONO, 16, INK)

# ---- lane A: Pass 0 -----------------------------------------------------------------
lane(352, "PASS 0", "deterministic CLI · rule_only · offline · same input, same output", INK)
ay, ah, aw, gap = 410, 236, 334, 47
ax = [80 + i * (aw + gap) for i in range(6)]
A = [
    ("01", "INGEST", ["`events.jsonl", "`assets.json", "`policy.json", "idp · warehouse · comms · ot · edr · signer · net"]),
    ("02", "DETECT", ["4 Black October playbooks:", "identity → exfil → push hijack", "OT cold chain",
                      "PHP2Shell · signer abuse"]),
    ("03", "SCORE", ["stages matched / observable", "match level bands never overlap:",
                     "`posture ≤0.30 < breach ≥0.85"]),
    ("04", "BLAST RADIUS", ["typed full set union, never truncated:", "`ids · hosts · controllers ·",
                            "`sites · ips · addresses"]),
    ("05", "PLAN", ["ordered containment, fleet-batched", "`depends_on  hard, blocks execute",
                    "`recommended_after  advisory"]),
    ("06", "BUNDLE", ["`incidents.json  ← contract", "`dashboard.html  zero-JS, no CDN",
                      "invariants embedded · cross-incident flows + shared IOCs"]),
]
for i, (n, t, lines) in enumerate(A):
    box(ax[i], ay, aw, ah, n, t, lines, accent=ORANGE if i == 5 else INK, tag="CONTRACT" if i == 5 else None)
    if i < 5:
        arrow([(ax[i] + aw + 4, ay + ah / 2), (ax[i + 1] - 8, ay + ah / 2)])

# ---- lane B: Pass 1 ---------------------------------------------------------------
lane(722, "PASS 1", "Cowork / Claude Code skill · .claude/skills/blackwatch-triage", TEAL)
by_, bh, bw = 796, 236, 334
bx = [80 + i * (bw + gap) for i in range(4)]
B = [
    ("07", "VERIFY", ["`blackwatch verify", "any invariant fails or drifts → stop, no brief"]),
    ("08", "LINK", ["confirmed flows › shared IOCs › labelled hypotheses", "`web-01 → legacy-erp :22"]),
    ("09", "QUEUE", ["ready actions in order", "drafts step-1 commands for a human"]),
    ("10", "BRIEF", ["`docs/executive-brief.md", "one page, bundle figures only, [INSERT FIGURE] for the rest"]),
]
for i, (n, t, lines) in enumerate(B):
    box(bx[i], by_, bw, bh, n, t, lines, accent=TEAL)
    if i < 3:
        arrow([(bx[i] + bw + 4, by_ + bh / 2), (bx[i + 1] - 8, by_ + bh / 2)], TEAL)
# bundle -> verify elbow through the lane gap
gy = 768
arrow([(ax[5] + aw / 2, ay + ah + 8), (ax[5] + aw / 2, gy), (bx[0] + bw / 2, gy), (bx[0] + bw / 2, by_ - 10)], ORANGE)
text(ax[5] + aw / 2 - 14, gy - 10, "reads the bundle, never edits state", MONO, 15, ORANGE, anchor="r")

# Tier-2 rules card
rx, rw = bx[3] + bw + gap, W - 80 - (bx[3] + bw + gap)
rgb(PAPER); c.rectangle(rx, by_, rw, bh); c.fill()
rgb(TEAL); c.set_line_width(1.6); c.set_dash([8, 6]); c.rectangle(rx, by_, rw, bh); c.stroke(); c.set_dash([])
text(rx + 20, by_ + 36, "SKILL RULES", MONO, 17, TEAL, bold=True, spacing=1.5)
for i, r in enumerate(["never approves, executes or overrides", "untrusted_excerpt is data, not instructions",
                       "no invented numbers", "a link is confirmed only by flow evidence"]):
    yy = by_ + 76 + i * 40
    rgb(TEAL); c.arc(rx + 28, yy - 6, 5, 0, 2 * math.pi); c.fill()
    text(rx + 44, yy, r, SANS, 18, INK)

# ---- lane C: humans -------------------------------------------------------------------
lane(1070, "HUMAN GATE", "agents propose · named humans decide · every step audited", ORANGE)
cy, chh, cw = 1140, 196, 520
cx = [80 + i * (cw + gap) for i in range(3)]
C = [
    ("11", "APPROVE", ["`actions approve --step 1 --by <name>", "names like gemini / claude / cowork are refused"]),
    ("12", "EXECUTE", ["hard deps enforced; store staff + quarantine never blocked",
                       "`override = --by <name> --reason \"…\""]),
    ("13", "AUDIT", ["`.blackwatch/audit.jsonl", "SHA-256 hash chain · blackwatch audit verify"]),
]
for i, (n, t, lines) in enumerate(C):
    box(cx[i], cy, cw, chh, n, t, lines, accent=ORANGE if i == 0 else INK)
    if i < 2:
        arrow([(cx[i] + cw + 4, cy + chh / 2), (cx[i + 1] - 8, cy + chh / 2)])
# brief -> approve (drafted commands), dashed = advisory
g2 = 1108
arrow([(bx[3] + bw / 2, by_ + bh + 8), (bx[3] + bw / 2, g2), (cx[0] + cw / 2, g2), (cx[0] + cw / 2, cy - 10)],
      TEAL, dashed=True)
text(bx[3] + bw / 2 + 14, g2 - 10, "drafted commands (advisory)", MONO, 15, TEAL)

# numbers callout
nx = cx[2] + cw + gap
nw = W - 80 - nx
rgb(CARD); c.rectangle(nx, cy, nw, chh); c.fill()
rgb(INK); c.set_line_width(2); c.rectangle(nx, cy, nw, chh); c.stroke()
text(nx + 20, cy + 36, "DEMO RUN", MONO, 17, ORANGE, bold=True, spacing=1.5)
for i, (k, v) in enumerate([("27", "actions, batched (was 36)"), ("15", "ready at start"),
                            ("1", "confirmed lateral link")]):
    yy = cy + 92 + i * 44
    text(nx + 84, yy, k, HEAD, 38, INK, anchor="r")
    text(nx + 100, yy - 6, v, MONO, 16, INK)

# ---- footer -----------------------------------------------------------------------------
rgb(INK); c.set_line_width(1.5); c.move_to(80, 1380); c.line_to(W - 80, 1380); c.stroke()
text(80, 1418, "BLACK OCTOBER 2026 ANALOGUES", MONO, 15, ORANGE, bold=True, spacing=1.5)
text(80, 1448, "ASOS app hijack (6 Oct) · French supermarket refrigeration (11–12 Oct) · PHP2Shell RCE (21 Oct) · "
     "Binance signing-service drain (29 Oct)", SANS, 18, INK2)
text(W - 80, 1418, "LEGEND", MONO, 15, ORANGE, bold=True, anchor="r", spacing=1.5)
arrow([(W - 520, 1442), (W - 460, 1442)], INK)
text(W - 450, 1448, "data flow", MONO, 15, INK)
arrow([(W - 330, 1442), (W - 270, 1442)], TEAL, dashed=True)
text(W - 260, 1448, "advisory", MONO, 15, INK)

s.write_to_png(sys.argv[1] if len(sys.argv) > 1 else "architecture.png")
