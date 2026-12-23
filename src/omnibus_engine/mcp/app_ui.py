# SPDX-License-Identifier: Apache-2.0
"""Self-contained SEP-1865 MCP App HTML loader for any MCP Apps-capable GUI host."""

from __future__ import annotations

import json
import os
from pathlib import Path

from omnibus_engine import __version__

APP_RESOURCE_URI = "ui://omnibus/app.html"
APP_MIME_TYPE = "text/html;profile=mcp-app"
DEFAULT_HTML_PATH = Path(__file__).resolve().parent / "assets" / "omnibus-app.html"
_VERSION_TOKEN = '"__OMNIBUS_VERSION__"'


def load_app_html() -> str:
    """Load the self-contained MCP App HTML with dynamic package version injection."""
    allow_custom = os.environ.get("OMNIBUS_ALLOW_CUSTOM_APP_HTML", "").strip() == "1"
    override = os.environ.get("OMNIBUS_APP_HTML", "").strip()
    # Gate arbitrary local HTML file overrides behind the explicit dev opt-in flag.
    if allow_custom and override:
        cand = Path(override)
        if cand.is_file():
            raw = cand.read_text(encoding="utf-8")
            return raw.replace(_VERSION_TOKEN, json.dumps(__version__))
    raw = DEFAULT_HTML_PATH.read_text(encoding="utf-8")
    return raw.replace(_VERSION_TOKEN, json.dumps(__version__))
