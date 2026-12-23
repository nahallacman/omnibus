# NOTICE — Omnibus (`omnibus-engine`)

Copyright 2026 Omnibus Authors and Contributors.
Licensed under the Apache License, Version 2.0 (the "License").

See [LICENSE](LICENSE) for the complete terms. This notice is informational and
does not modify the License, including the exceptions stated in Sections 7 and 8.

## 1. Public Open-Source Release & No-Warranty Disclaimer ("AS IS" — Apache 2.0 Sections 7 & 8)
This software is published under the single **Apache License, Version 2.0** and is provided on an **"AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND**, either express or implied, including without limitation any warranties or conditions of TITLE, NON-INFRINGEMENT, MERCHANTABILITY, or FITNESS FOR A PARTICULAR PURPOSE (Section 7), and with full Limitation of Liability (Section 8).

## 2. Commercial Distribution, SaaS & Enterprise Usage Rights (Apache 2.0 Sections 2, 4 & 9)
Under the Apache License 2.0 (and as original copyright holder), you are free to reproduce, prepare derivative works of, and distribute copies or commercial editions of this software, deploy it internally across enterprise organizations, offer hosted SaaS editions, or sell paid support/warranty agreements under Section 9. Section 6 also reserves all trademark and brand rights in the project name.

## 3. Architectural Scope of This Release
This repository distributes **Omnibus** (`omnibus-engine`), the Knowledge, Skill & State Plane for the three-pillar platform ecosystem (`Meshworks` · `Omnibus` · `OpsCryer`):
- **Hierarchical Multi-Scope Override Engine:** Deterministic `company < group < personal < project (.ai/)` skill and directive compilation with `non_overridable` security baselines and continuous drift detection.
- **MLS Lattice & Cryptographic Governance:** Dynamic `(rank, compartments)` Bell-LaPadula lattice, attenuated access leases, AES-256-GCM HKDF local envelopes, monotonic session tainting, hash-pinned override consent, and M-of-N declassification capsules.
- **3-Tier Knowledge Graph, Harvesters & Antigravity Plugin:** Bounded KG curation (`omnibus kg`), zero-AI local Obsidian vault harvesting, Kubernetes/Prometheus/GitLab harvesters, Backstage `v1alpha1` export, and standalone pre-dumped context anchors consumed without runtime Omnibus dependencies.

## 4. Third-Party Dependencies & Licenses
`omnibus-engine` declares the following direct third-party dependencies in `pyproject.toml`:

### Core Runtime Dependencies (Installed by Default)
| Package | Specifier | License |
| :--- | :--- | :--- |
| `cryptography` | `>=42` | Apache-2.0 OR BSD-3-Clause |
| `PyJWT[crypto]` | `>=2.14.0,<3` | MIT |
| `PyYAML` (`pyyaml`) | `>=6.0` | MIT |

### Optional Extras (Opt-In PyPI Packages Only)
| Package | Extra(s) | Specifier | License |
| :--- | :--- | :--- | :--- |
| `fastapi` | `server`, `full` | `>=0.115,<1` | MIT |
| `uvicorn` | `server`, `full` | `>=0.32,<1` | BSD-3-Clause |
| `pydantic` | `server`, `full` | `>=2.9,<3` | MIT |
| `psycopg[binary]` | `postgres` | `>=3.2,<4` | **LGPL-3.0-only** |

### Optional Companion (Installed from Tagged GitHub Release — Not PyPI)
| Package | Distribution Source | License |
| :--- | :--- | :--- |
| `meshworks` (`>=2.0`) | Tagged GitHub release (`pip install "git+https://github.com/nahallacman/meshworks.git@v2.0.1"`) — intentionally omitted from `pyproject.toml` PyPI extras to prevent dependency confusion | Apache-2.0 |

> **LGPL-3.0-only Notice (`postgres` extra):** `psycopg[binary]` is strictly optional and is **not** installed with default `omnibus-engine` or Tier 2 Antigravity plugin installs. If you enable the optional `omnibus-engine[postgres]` extra and redistribute combined binaries, containers, or packages containing `psycopg[binary]`, you must satisfy the **LGPL-3.0-only** copyleft notice, copyright/license inclusion, and library-replacement/source-availability obligations for `psycopg` and its bundled native libraries.
