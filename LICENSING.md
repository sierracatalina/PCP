# Licensing

Purpose-bound Capability Protocol (`PCP`) preserves its existing MIT license across the repository and additionally offers Apache License 2.0 (`MIT OR Apache-2.0`) for applicable PCP software, schemas, and tests whose licensing rights are established in repository history.

## Dual-licensed software and schemas (`MIT OR Apache-2.0`)

At your option, the following files may be used under either the [MIT License](LICENSE) or the [Apache License, Version 2.0](LICENSE-APACHE):

- `pcp_reference/`
- `schemas/*.json`
- `conformance/manifest.json` and `conformance/manifest.schema.json`
- `scripts/`
- `tests/__init__.py`, `tests/common.py`, and `tests/test_*.py`
- `pyproject.toml` and `.github/workflows/ci.yml`

Copyright (c) 2026 Sierra Catalina. If you elect Apache License 2.0 for these files, the controlling text is in [LICENSE-APACHE](LICENSE-APACHE). If you elect MIT, the controlling text is in [LICENSE](LICENSE).

Any repository file not explicitly listed in this section remains licensed under the [MIT License](LICENSE) only.

## Specifications and prose (`MIT`)

The following non-code material remains licensed under the [MIT License](LICENSE) only, preserving existing copyright and contribution notices as recorded in repository history:

- `docs/`
- `README.md`, `CHANGELOG.md`, and `LICENSING.md`
- `schemas/README.md` and `tests/fixtures/aaa/README.md`

## Provenance-isolated and upstream snapshot fixtures (`MIT` only)

The following directory remains under the existing [MIT License](LICENSE) only and is **not** dual-licensed under Apache License 2.0:

- `tests/fixtures/aaa/` (`agents.schema.json`, `ai-instructions.schema.json`, `agents.json`, `ai-instructions.json`, and `README.md`)

`tests/fixtures/aaa/agents.schema.json` and `tests/fixtures/aaa/ai-instructions.schema.json` are byte-for-byte snapshots from `sierracatalina/agent-aware-starter` tag `v0.1.0` (`d5b6b5b806a6e68a5fe07af320dbc7ded9b31c29`), published under the MIT License and incorporating commit `711e5e1f207443cb51289aab21a26b42c8dc25b1` authored by `ren <ren@ouro.chat>`. In addition, `tests/fixtures/aaa/` was modified in PCP commit `c33ab214f93e3b2d842cad4041083d147c904226` authored by `ren <ren@ouro.chat>`. Because repository history alone does not establish third-party or entity copyright assignment for that author identity, these fixture files retain their MIT terms and upstream provenance notices. They are excluded from the `pcp_reference*` package declared in `pyproject.toml`.

## Prior grants, third-party material, and IETF boundary

- **Prior MIT grants preserved:** All commits and tags (including `v0.1`) published under the MIT License retain their irrevocable MIT grant. Nothing in this file revokes prior MIT permissions or alters existing copyright and permission notices.
- **Third-party dependencies and notices:** External Python dependencies declared in `pyproject.toml` (such as `cryptography` and `jsonschema`), quoted standards, and linked external material remain governed by their own licenses and notices.
- **IETF submission boundary:** Repository licenses do not establish, replace, or modify IETF Internet-Draft contribution terms (including IETF Note Well, BCP 78 / RFC 5378, and BCP 79 / RFC 8179). Any future standards-track submission is governed separately.

No license grants trademark rights or implies endorsement, protocol adoption, production readiness, security certification, or warranty.
