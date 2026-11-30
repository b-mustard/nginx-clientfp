# 050 — FoxIO's patent claim does not stop JA4T

- Date: 2026-11-30
- Type: human

## Context
FoxIO says that JA4T is patent pending (`doc/ja4t.md`). Decision 049 settled copyright: the project copies no code
under the FoxIO License. It left the patent claim open, to decide before JA4T goes into the module.

## Decision
- The patent claim does not stop the project from implementing JA4T (maintainer's choice). The maintainer's
  reasons:
  - Software patents are not permitted where the maintainer lives, so a JA4T patent, if FoxIO gets one, has no
    effect there.
  - It is doubtful that a way to list TCP option numbers in their order can be patented at all.
- With decision 049, this settles the license and patent questions of JA4T. A JA4T implementation can go into the
  module under BSD-2-Clause when the maintainer asks for it.
- Automatic: `doc/ja4t.md` gives this decision. It also says that the decision is based on the maintainer's
  jurisdiction, and that users and redistributors in other countries must check the situation there.
