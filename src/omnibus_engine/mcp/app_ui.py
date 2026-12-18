# SPDX-License-Identifier: Apache-2.0
"""Self-contained SEP-1865 MCP App HTML loader for any MCP Apps-capable GUI host."""

from __future__ import annotations

import os
from pathlib import Path

APP_RESOURCE_URI = "ui://omnibus/app.html"
APP_MIME_TYPE = "text/html;profile=mcp-app"
DEFAULT_HTML_PATH = Path(__file__).resolve().parent / "assets" / "omnibus-app.html"
ASSETS_DIR = DEFAULT_HTML_PATH.parent.resolve()


def load_app_html() -> str:
    """Load the self-contained MCP App HTML (supports OMNIBUS_APP_HTML override within assets/)."""
    override = os.environ.get("OMNIBUS_APP_HTML", "").strip()
    if override:
        try:
            cand = Path(override).resolve()
        except (OSError, ValueError):
            cand = None
        if cand is not None and cand.is_relative_to(ASSETS_DIR) and cand.is_file():
            return cand.read_text(encoding="utf-8")
    return DEFAULT_HTML_PATH.read_text(encoding="utf-8")
