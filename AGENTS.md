## Go

When writing or reviewing Go code, follow [Effective Go](https://go.dev/doc/effective_go). Consult current Go documentation for features it does not cover.

## TUI configuration

The current TUI has no execution backend. When backends or specifications change, review every affected configuration option, including availability, validation, help, and save/load behavior; preserve configuration compatibility where required by the applicable specification. Do not imply that draft offers can be executed or that source checks approve a release. Existing target-specific release gates remain blocked pending explicit reassessment.

## Temporary artifacts

Create all task files and artifacts inside the repository. Store temporary prototypes, tests, and architecture-review artifacts under the Git-ignored repository-root `.tmp/`; do not create files in OS temp directories or elsewhere outside the repository.

## Agent skills

### Issue tracker

Issues and specs are tracked as GitHub issues. See `docs/agents/issue-tracker.md`.

### Triage labels

Use `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, and `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Use the single-context layout. See `docs/agents/domain.md`.
