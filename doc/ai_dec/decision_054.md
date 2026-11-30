# 054 — Tests on ubuntu-26.04 for each commit, on every target before a release

- Date: 2026-11-30
- Type: human

## Context
After a change to nginx, the module or a patch, AGENTS.md asked for all 8 packages to be built again. The full
suite then ran on ubuntu-24.04 for both lines, and the package tests on the other three targets. On the 2-CPU
development host this took about 55 minutes. The ASan and valgrind builds of nginx, and the image of the C core and
fuzz tests, used ubuntu-24.04. The maintainer asked to test only ubuntu-26.04 for each commit, and to run the full
set before a release.

## Decision
- For each commit, after a change to nginx, the module or a patch: build the ubuntu-26.04 package and the ASan and
  valgrind builds for both lines, then run `-m nginx` on ubuntu-26.04 for each line, about 20 minutes. Both lines,
  because each line has its own patches (maintainer's choice, over 1.31 only and over package tests only).
- The ASan and valgrind builds of nginx run in the ubuntu-26.04 build image. The C core and fuzz tests run in an
  ubuntu-26.04 image. Testing for a commit then uses one distribution (maintainer's choice, over keeping
  ubuntu-24.04).
- Before a release: build all 8 packages from the release commit, and the ASan and valgrind builds for both lines.
  Run the full suite on ubuntu-26.04 for both lines, the package tests (`-k "not asan and not valgrind"`) on the
  other three targets for both lines, and the C core and fuzz tests (maintainer's choice, over the ASan and valgrind
  builds on every target).
- The test sets are written policy in AGENTS.md and `tests/README.md`; no new command runs them (maintainer's
  choice).
- Automatic: the default `--target` of the tests becomes `ubuntu-26.04`. `./build.sh check` stays before every
  commit. The C core tests for C changes, and the fuzz tests for parser changes, stay as they were.
