"""Embeddable SVG badge generator for README files."""
from __future__ import annotations

from html import escape


def generate_grade_badge_svg(grade: str, score: int) -> str:
    """Generate a shields.io-style SVG badge: 'Scanned by CyberPowerHouse | Grade X (YY/100)'."""
    safe_grade = escape(grade[:2])
    color_map = {
        "A": "#10b981",
        "B": "#06b6d4",
        "C": "#f59e0b",
        "D": "#f97316",
        "F": "#ef4444",
    }
    bg = color_map.get(safe_grade[:1].upper(), "#6366f1")
    right_text = f"Grade {safe_grade} ({score}/100)"
    left_width = 164
    right_width = 114
    total = left_width + right_width

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="22" role="img" aria-label="CyberPowerHouse: {escape(right_text)}">
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#fff" stop-opacity=".12"/>
    <stop offset="1" stop-opacity=".12"/>
  </linearGradient>
  <clipPath id="r"><rect width="{total}" height="22" rx="4" fill="#fff"/></clipPath>
  <g clip-path="url(#r)">
    <rect width="{left_width}" height="22" fill="#0f172a"/>
    <rect x="{left_width}" width="{right_width}" height="22" fill="{bg}"/>
    <rect width="{total}" height="22" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" font-size="11">
    <text x="{left_width / 2}" y="15" font-weight="600">Scanned by CyberPowerHouse</text>
    <text x="{left_width + right_width / 2}" y="15" font-weight="700">{escape(right_text)}</text>
  </g>
</svg>"""
