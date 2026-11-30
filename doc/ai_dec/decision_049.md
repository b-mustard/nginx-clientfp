# 049 — JA4T is described in our own words, with its license status

- Date: 2026-11-30
- Type: automatic

## Context
The maintainer asked for a description of JA4T, the TCP fingerprint of FoxIO, from FoxIO's blog post, to prepare
TCP fingerprinting. The blog post has no open license. FoxIO publishes no written JA4T specification: only a
diagram, a table of fingerprints and two implementations, under the FoxIO License 1.1. FoxIO says that JA4T, as all
of JA4+ except JA4 itself, is patent pending. The FoxIO License 1.1 permits only non-commercial use.

## Decision
- `doc/ja4t.md` describes JA4T in our own words, under the license of the project (decision 043). It copies no
  text or picture from FoxIO. It quotes published fingerprint values as test data, with their source.
- The definition comes from the blog post and the diagram. Where they say nothing, the document gives the behavior
  of FoxIO's implementations. Where the implementations disagree, it shows each one and leaves the choice to the
  implementation.
- The document gives the license and patent status of JA4T first, so that the maintainer knows it before deciding
  to implement JA4T. This decision does not add JA4T to the module.
