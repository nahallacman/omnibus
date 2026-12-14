<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing to Omnibus

Thank you for your interest in contributing to **Omnibus** (`omnibus-engine`)!

## Development Setup

```bash
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\Activate.ps1 on Windows
pip install -e ".[server,dev]"
```

## Engineering Standards

1. **Module Boundaries (`<= 700` LOC):** Every production Python module under `src/omnibus_engine/` must remain `<= 700` lines and begin with `# SPDX-License-Identifier: Apache-2.0`.
2. **Single OS Adapter Boundary:** Keep OS-specific logic isolated inside `src/omnibus_engine/platform/adapter.py` (no direct `os.name` or `sys.platform` checks elsewhere in `src/omnibus_engine/`).
3. **Air-Gapped Unit Tests:** Unit tests under `tests/unit/` must pass with zero outbound network access under `meshworks.airgap.enforce_airgap_socket_trap()`.
4. **Line Endings & Commits:** Use `LF` (`\n`) line endings and lowercase [Conventional Commits](https://www.conventionalcommits.org/) (`feat: ...`, `fix: ...`, `docs: ...`, `ci: ...`, subject `<= 100` chars).
5. **Public OPSEC:** Never commit internal hostnames, private LAN IPs, raw tokens, or private Knowledge Graph data; use `example.org` / RFC 5737 documentation placeholders in tests and fixtures.
6. **Plugin Hygiene:** Any changes under `plugin/` must keep `plugin/plugin.json` strictly within the Antigravity plugin schema (verified automatically by `scripts/ci_verify.py`).

## Pre-Submit Verification

Run the full offline verification gate before opening a Pull Request:

```bash
python scripts/ci_verify.py
```

## License

By contributing, you agree that your contributions will be licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
