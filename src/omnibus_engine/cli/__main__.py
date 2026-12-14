# SPDX-License-Identifier: Apache-2.0
"""Allow ``python -m omnibus_engine.cli ...`` invocation."""

from __future__ import annotations

import sys

from omnibus_engine.cli.main import main

if __name__ == "__main__":
    sys.exit(main())
