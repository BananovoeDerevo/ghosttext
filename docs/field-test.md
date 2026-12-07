# Field test: GhostText against four popular repositories

_GhostText 0.2.0, shallow clones, December 2026. Goal: measure false-positive
noise in the wild and calibrate rules against real repositories before launch._

## Method

```console
$ git clone --depth 1 <repo>
$ ghosttext scan <repo>
```

| Repository | HEAD | Files scanned* | Stack |
|---|---|---|---|
| BurntSushi/ripgrep | `3e85c6c` | 221 | Rust CLI |
| cli/cli | `a62be38` | 1642 | Go CLI (GitHub CLI) |
| sindresorhus/awesome | `bc98e51` | 18 | Markdown lists |
| expressjs/express | `43fca52` | 216 | JavaScript framework |

\* after binary sniffing (see calibration below). Default exit threshold:
findings at `medium` and above fail the scan.

## Headline result

**No critical findings, and no decoded hidden payloads, in any of the four
repositories.** Whatever prompt-injection-by-invisible-text exists in the
wild, it is not sitting in these well-maintained projects. Every finding
below was classified by hand.

## Before calibration (0.2.0 as shipped)

| Repository | Findings | Worst divergence |
|---|---|---|
| ripgrep | 17 (4 high, 13 medium) | 100/100 |
| cli/cli | 30 (1 high, 29 medium) | 70/100 |
| awesome | 93 (2 high, 89 medium, 2 low) | 100/100 |
| express | 0 | 0/100 |

## What the noise was made of

1. **Binary assets scanned as text** — Illustrator `.ai` files (bare-CR line
   endings, stray BOMs, NULs, a coincidental U+061C byte), a Brotli-compressed
   test fixture (`.br`), and a compressed git object inside cli/cli's test
   fixtures. These produced the awesome repo's 93 findings and most HIGHs.
2. **Ordinary HTML comments at MEDIUM** — GitHub issue/PR templates and a
   Windows manifest use rendered-invisible comments as maintainer guidance.
   Legitimate, common, and drowning real signal at medium severity.
3. **Intentional test data** — ripgrep's regression tests contain literal ANSI
   escapes and a file deliberately named `sherlock-nul.txt` containing NUL
   bytes; unicode test strings trip mixed-script identifiers. Correct-by-
   construction false positives: test fixtures are *supposed* to contain
   the weird bytes.

## Calibration shipped in response (0.2.1)

- **Binary sniffing**: files are skipped when the first block contains NULs,
  >1% control bytes, or >2% invalid UTF-8 replacement characters (compressed/
  binary data in disguise). Binary extensions added (`.ai`, `.br`, `.zst`,
  `.lz4`, object files, installers, disk images…).
- **Ordinary hidden comments are LOW**: instruction-like or decodable hidden
  comments stay CRITICAL/HIGH; plain maintainer notes drop to LOW so they
  don't fail the default gate.

## After calibration

| Repository | Findings | Detail | Worst divergence |
|---|---|---|---|
| ripgrep | 15 | 8 low hidden comments (manifest), 4 high ANSI escapes in regression tests, 3 medium intentional test data (NUL fixture, unicode strings) | 100/100 |
| cli/cli | 26 | 23 low hidden comments (templates), 3 medium mixed-script identifiers in test strings | 21/100 |
| awesome | 2 | 2 low hidden comments in the PR template; scan exits 0 | 6/100 |
| express | 0 | — | 0/100 |

## Verdict

- **True-positive rate on hostile payloads:** n/a — no hostile payloads found
  (which is itself the good news for these projects).
- **False positives remaining:** concentrated in test fixtures, where weird
  bytes are the point. Maintainers can gate with `--fail-on critical` — a
  threshold none of the four repos trips.
- **Noise at the default gate:** 0 files in express/awesome fail; cli/cli
  fails only on 3 medium mixed-script hits in tests; ripgrep's deliberate
  ANSI/NUL fixtures fail at high/medium by design.

GhostText's own repository (which contains a deliberately poisoned example
project) scans clean outside that example — the calibration above is what
keeps real-world repos equally quiet.
