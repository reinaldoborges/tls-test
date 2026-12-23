## Go

When writing or reviewing Go code, follow [Effective Go](https://go.dev/doc/effective_go). Consult current Go documentation for features it does not cover.

## TUI configuration

When backends or specifications change, review the TUI configuration: expose new options, remove deprecated controls, and align backend-specific availability, validation, help, and save/load behavior. Finish only when every affected option is accounted for, preserving required compatibility with existing configuration files.

## Temporary artifacts

Create all task files and artifacts inside the repository. Store temporary prototypes, tests, and architecture-review artifacts under the Git-ignored repository-root `.tmp/`; do not create files in OS temp directories or elsewhere outside the repository.

## Agent skills

### Issue tracker

Issues and specs are tracked as GitHub issues. See `docs/agents/issue-tracker.md`.

### Triage labels

Use `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, and `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Use the single-context layout. See `docs/agents/domain.md`.
