# SPDX-License-Identifier: Apache-2.0
"""Self-contained SEP-1865 MCP App HTML loader for any MCP Apps-capable GUI host."""

from __future__ import annotations

import os
from pathlib import Path

APP_RESOURCE_URI = "ui://omnibus/app.html"
APP_MIME_TYPE = "text/html;profile=mcp-app"
DEFAULT_HTML_PATH = Path(__file__).resolve().parent / "assets" / "omnibus-app.html"


def load_app_html() -> str:
    """Load the self-contained MCP App HTML (supports OMNIBUS_APP_HTML override for hot-reload)."""
    override = os.environ.get("OMNIBUS_APP_HTML", "").strip()
    if override:
        cand = Path(override)
        if cand.is_file():
            return cand.read_text(encoding="utf-8")
    return DEFAULT_HTML_PATH.read_text(encoding="utf-8")
