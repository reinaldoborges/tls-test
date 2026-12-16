## Go

When writing or reviewing Go code, follow [Effective Go](https://go.dev/doc/effective_go). Consult current Go documentation for features it does not cover.

## Temporary artifacts

Use the Git-ignored repository-root `.tmp/` for temporary prototypes, tests, and architecture-review artifacts. Keep files the user may read or use inside the repository, not `/tmp` or other external directories.

## Agent skills

### Issue tracker

Issues and specs are tracked as GitHub issues. See `docs/agents/issue-tracker.md`.

### Triage labels

Use `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, and `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Use the single-context layout. See `docs/agents/domain.md`.
