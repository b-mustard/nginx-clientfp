# 049 — JA4T is described in our own words, with its license status

- Date: 2026-11-30
- Type: human

## Context
The maintainer asked for a description of JA4T, the TCP fingerprint of FoxIO, from FoxIO's blog post, to prepare
TCP fingerprinting. The blog post has no open license. FoxIO publishes no written JA4T specification: only a
diagram, a table of fingerprints and two implementations, under the FoxIO License 1.1. FoxIO says that JA4T, as all
of JA4+ except JA4 itself, is patent pending. The FoxIO License 1.1 permits only non-commercial use.

After reading the document, the maintainer asked for an explicit rule: copy no code under the FoxIO License, so
that the project is free of FoxIO's copyright.

## Decision
- No code under the FoxIO License 1.1 goes into this project (maintainer's choice). This includes FoxIO's Zeek
  script, its Wireshark plugin, JA4TScan and every other JA4+ implementation. Code is not translated or adapted from
  them either. A JA4T implementation is written from `doc/ja4t.md`, so that the code of the project is free of
  FoxIO's copyright.
- This rule is about copyright only. The patent claim on JA4T is a separate question, to decide before an
  implementation (`doc/ja4t.md`).
- `doc/ja4_sig.md` is not affected: it is a document under BSD-3-Clause, not code under the FoxIO License
  (decision 043).
- Automatic: `doc/ja4t.md` describes JA4T in our own words, under the license of the project (decision 043). It
  copies no text or picture from FoxIO. It quotes published fingerprint values as test data, with their source.
- Automatic: the definition comes from the blog post and the diagram. Where they say nothing, the document gives the
  behavior of FoxIO's implementations, described in our own words. Where the implementations disagree, it shows each
  one and leaves the choice to the implementation.
- Automatic: the document gives the license and patent status of JA4T first, so that the maintainer knows it before
  deciding to implement JA4T. This decision does not add JA4T to the module.

Note: decision 050 settles the patent claim.
