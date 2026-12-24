# Pivot history and evidence

This page records which historical decisions and evidence remain useful after
the backend-free pivot. It does not replace the original records, revise
release criteria, or claim that the pivot has passed implementation checks.
The [documentation map](index.md), [research index](research/README.md), and
[TUI workflow specification](tui-workflow.md) provide the subject summaries.

## Dated decision record

| Date / source | Record and interpretation |
|---|---|
| 2026-12-15 | Go TLS and CIRCL research snapshots: Go 1.27.5 source/API findings and a then-scoped first-release recommendation. These are historical/version-relative, not a current backend decision. See the [Go summary](research/go-tls.md) and [CIRCL provenance](research/README.md#source-provenance). |
| 2026-12-21 | Issue #36 alternative-backend research inspected GnuTLS, wolfSSL, s2n-tls, and Rustls. Its GnuTLS-first/wolfSSL comparison recommendation is historical, not a pivot mandate. See [alternative research](research/alternative-backends.md). |
| 2026-12-22 | OpenSSL 3.5 integration research and package/header snapshots. Source inspection and package listings were not application integration or native target validation. See [OpenSSL research](research/openssl.md). |
| 2026-12-24 | Issues [#106](https://github.com/reinaldoborges/tls-test/issues/106#issuecomment-8041336241) and [#107](https://github.com/reinaldoborges/tls-test/issues/107#issuecomment-8041507947) resolved how to preserve TLS research, TUI decisions, and release evidence. Summaries retain provenance and distinguish historical evidence from current guarantees. |
| 2026-12-24 | Issue [#104](https://github.com/reinaldoborges/tls-test/issues/104#issuecomment-8041118990) defines the backend-free TUI baseline; issue [#109](https://github.com/reinaldoborges/tls-test/issues/109#issuecomment-8042158897) orders the implementation work. The workflow page documents this target without claiming implementation. |
| Pre-pivot checkpoint | The local checkpoint `pre-tls-backend-decision` is pinned at commit [`116c63f`](https://github.com/reinaldoborges/tls-test/tree/116c63fe6ed13c8df6d67e0524c9beca5992cb95). Backend-enabled commands, UI, and test results at or before that revision are historical; they are not current pivot behavior. |

## Historical TUI acceptance

The original acceptance artifact is
[`docs/evidence/issue-88-tui-acceptance.md` at `338fb05`](https://github.com/reinaldoborges/tls-test/blob/338fb05a36514870b4c53718ddf59ddd9d9b1473/docs/evidence/issue-88-tui-acceptance.md).
Issue #88 says the evidence was recorded in local commit `338fb05`. The record
describes production tests and a controlled tmux run on Linux x86-64, Go
1.27.5, tmux 3.5a with extended keys disabled, and OpenSSL 3.5.10. A local
loopback fixture was used; no public TLS target was contacted.

The artifact also distinguishes user-reported direct-terminal checks in foot
1.28.0 and user-reported mouse checks from the assistant-observed walkthrough.
It explicitly says the assistant could not perform a direct-terminal run
because the command streams were not TTYs. This evidence validates only the
historical backend-enabled implementation and its recorded source/test
contexts. It is not evidence that the backend-free baseline's empty Start,
execution, or report behavior is implemented or verified.

The detailed test names, environment, commands, resize and no-color
observations, cancellation races, and export behavior remain in the evidence
record; this page intentionally does not rewrite it. Current pivot
verification must freshly cover applicable keyboard, accessibility, editing,
persistence, resize, and empty-state scenarios. Mouse functionality remains
part of the intended interaction design, but issue #109 makes a fresh human
mouse review and direct-terminal review optional; do not claim either unless
performed. The live execution, cancellation, event-log, and result-dependent
report scenarios are deferred, not passed for the pivot.

The accepted visual prototype is likewise design evidence only. Its source is
pinned in [issue #79's handoff](https://github.com/reinaldoborges/tls-test/issues/79#issuecomment-8003224799)
to commit `1e11bb34373aac5f04084c84370c6f50d1a16834`; simulated results are
not production observations.

## Release gates

The authoritative existing record is
[`docs/evidence/issue-67-release-matrix.md` at `6757d33`](https://github.com/reinaldoborges/tls-test/blob/6757d337c30fa741482422a10e2116eabd9f35be/docs/evidence/issue-67-release-matrix.md).
It marks all three target artifacts blocked:

| Target | Gate in the evidence record |
|---|---|
| `ubuntu-24.04-amd64` | Blocked: container-only candidate checks; native Ubuntu host and full matrix missing. |
| `omarchy-amd64` | Blocked: no candidate/native run or validated release recipe. |
| `linux-arm64-image` | Blocked: no candidate/native run; native ARM64 host and daemon required, without emulation. |

Source tests, partial/container checks, package listings, and the focused
source-level PQC “RELEASE GATE PASSED” text do not replace these target-specific
gates. The release evidence says the issue #101 source-validation checks did
not validate a packaged native candidate; it leaves the target gates in force.
No gate was reassessed or changed by the documentation task. Issue #107
requires retaining these gates pending explicit reassessment.

## Provenance and limitations

- Research source files are pinned to immutable commit hashes in the
  [research index](research/README.md#source-provenance). Notes retain their
  source dates, version scope, and distinction between API inspection,
  prototype observation, and observed project tests.
- Issue #65's “RELEASE GATE PASSED” label refers only to the focused source
  peer test described in that record; it is not the #46/#43 packaged-artifact
  release gate. The source record says the native OpenSSL path rejected
  explicit PQ selections; do not infer OpenSSL parity from Go client tests.
- Issue #14 records a failed OpenSSL ML-DSA TLS attempt and a distinct
  successful Rustls peer run. Neither the failure cause nor universal behavior
  is established.
- Historical recommendations in #36 and the CIRCL note do not choose a
  backend for the pivot. The backend-free baseline supersedes prior backend
  selection/control details as described in the [workflow spec](tui-workflow.md).
- Evidence records and historical source commits can disappear remotely. The
  summaries retain the relevant findings, scope, and available provenance;
  links are immutable references, not a promise of permanent hosting.
