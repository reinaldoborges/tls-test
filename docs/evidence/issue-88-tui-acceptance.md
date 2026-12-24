# Issue #88: integrated TUI acceptance evidence

**Status: production TUI acceptance passed.** Production tests and the tmux
walkthrough below passed. The user also reported a direct-terminal pass and
confirmed that mouse click targets and wheel scrolling passed.

## Authoritative contracts

This evidence maps production behavior to the approved decisions; it does not
replace them:

- [Navigation and responsive layout](https://github.com/reinaldoborges/tls-test/issues/74#issuecomment-7997684057)
- [Configuration and explicit offers](https://github.com/reinaldoborges/tls-test/issues/75#issuecomment-7998016850)
- [Execution, logs, and reports](https://github.com/reinaldoborges/tls-test/issues/78#issuecomment-7998226135)
- [Human-accepted prototype refinements](https://github.com/reinaldoborges/tls-test/issues/76#issuecomment-8002938737)
- [Canonical implementation handoff](https://github.com/reinaldoborges/tls-test/issues/79#issuecomment-8003224799)

The accepted prototype is design evidence only. Its simulated state is not
used as production verification.

## Configuration inventory coverage

| Inventory entry | Production evidence |
|---|---|
| Operation, backend, and HTTPS URL | `TestConfigurationExplainsOperationBackendTrustAndCAState`, `TestControlPaneRequiresFocusedStartAndReportsResult`, `TestControlPaneMapsTLSAndCustomTrustIntoHTTPSRun` |
| Trust policy choices and their meanings | `TestConfigurationExplainsOperationBackendTrustAndCAState`, `TestControlPaneUnverifiedRunWarnsAndResetsTrust`, `TestControlPaneOnlyRequiresCAFileForCustomTrust` |
| CA file, embedded material, replacement, and inactive retention | `TestLoadedCAIsReusedWithoutItsOriginalFile`, `TestSavingResolvesCAFileAndResavesEmbeddedCA`, `TestControlPaneCAReplacementFailurePreservesEmbeddedMaterial`, `TestControlPaneSavingFileCAKeepsMaterialWhenSourceDisappears` |
| TLS versions, including legacy constraints | `TestConfigurationShowsEveryOfferModeAndFullSelectionSummary`, `TestVersionSelectorKeyboardFilteringRetainsHiddenChoices`, `TestVersionSelectorRejectsLegacyWithoutOptIn`, `TestStartRejectsInexpressibleExactHTTPSVersionsBeforeService` |
| TLS 1.0–1.2 cipher suites | `TestCipherSelectorRetainsFilteredChoicesAndDefaultMode`, `TestCipherSelectionRequiresSharedLegacyOptIn`, `TestCipherSelectionStartsOnlyOnGoAndIsRetainedAcrossBackends` |
| TLS 1.3 cipher suites | `TestTLS13CipherSuiteSelectorFiltersRetainedChoicesAndRejectsGoWhenActive`, `TestTLS13CipherSuiteSelectionIsInactiveOutsideTLS13`, `TestTLS13CipherSuiteSelectorFlagsUnavailableOpenSSLAndRequiresChoices` |
| Key-exchange groups | `TestKeyExchangeSelectorUsesSharedModesSearchAndRetainsSelection`, `TestKeyExchangeSelectorMarksTLS13GroupsInactive`, `TestPolicyUnavailableGroupRemainsSelectedAndCannotStart` |
| Signature schemes | `TestSignatureSelectorSearchRetainsHiddenChoicesAndBlocksUnsupportedStart`, `TestSignatureSelectorRetainsChoicesAcrossBackendAndDefaultMode` |
| Separate legacy, insecure-suite, and hybrid policy fields | `TestConfigurationPresentsSeparateBooleanPolicyControls`, `TestControlPaneMapsTLSAndCustomTrustIntoHTTPSRun`, `TestInputSnapshotProjectsReusableConfiguration` |
| Configuration path, Save/Load, explicit Start, and fixed discovery limits | `TestControlPaneConfigurationPathCanBeEnteredBeforeSave`, `TestControlPaneSavesAndLoadsHTTPSConfigurationWithoutRunning`, `TestControlPaneDirtyLoadRequiresDiscardConfirmation`, `TestControlPaneSaveRequiresOverwriteConfirmationAndShowsFilesystemErrors`, `TestDiscoveryAuthorizationWarningIsVisibleBeforeStartAtMinimumSize` |

Schema initialization and retained inactive choices remain compatibility
metadata, not additional user controls. Fixed discovery limits remain
read-only. Backend support and stored-versus-executable behavior use the
existing schema and service validation; this work does not add engine
capabilities or change TLS policy semantics.

## Canonical scenario coverage

| Contract scenarios | Production evidence |
|---|---|
| Navigation: persistent tabs, keyboard fallback, modal capture, scrolling, resize, outcome without focus stealing | `TestControlPaneTabsSupportFunctionKeysAndFocusedKeyboardNavigation`, `TestCapabilitySelectorCapturesTabSwitchAndRestoresLauncherFocus`, `TestCapabilitySelectorFocusScrollsActionsIntoViewAndMouseCancels`, `TestPageKeysScrollTheActivePaneWithoutChangingFocus`, `TestControlPaneMouseSelectsTabsAndWheelScrollKeepsKeyboardFocus`, `TestControlPaneAreaNavigationAndResizeDoNotCancelRun`, `TestControlPaneHTTPSFixtureTabJourney` |
| No-color cues, contextual help, and minimum layout | `TestPlainTextKeepsTabFocusAndOutcomesDistinct`, `TestContextualHelpCapturesNavigationAndEscRestoresSelectedTab`, `TestReportViewFallsBackToPlainTextWhenNoColorIsSet`, `TestControlPaneFitsMinimumTerminal`, `TestLongReportStaysWithinMinimumTerminalHeight` |
| Offer modes, retained/hidden selections, Apply/Cancel, active/inactive/backend limits | `TestConfigurationShowsEveryOfferModeAndFullSelectionSummary`, `TestOfferModeKeyboardChangesPreserveChoicesAndSnapshot`, `TestOfferModeMouseControlsAreReachable`, `TestVersionSelectorKeyboardFilteringRetainsHiddenChoices`, `TestKeyExchangeSelectorUsesSharedModesSearchAndRetainsSelection`, TLS 1.3 and signature selector tests listed above |
| Validation focus, safe persistence, overwrite/discard decisions, embedded CA reuse | `TestInvalidStartFocusesAndShowsTheFirstRelevantField`, `TestConfigurationPathControlShowsItsPromptOnce`, persistence and CA tests listed above |
| Immutable execution, locks, valid/invalid Start, cancellation, quit, stale and duplicate messages | `TestControlPaneRequiresFocusedStartAndReportsResult`, `TestControlPaneInvalidStartPreservesPreviousReport`, `TestControlPanePersistenceIsLockedDuringRun`, `TestControlPaneCancelsHTTPSAfterNavigatingAway`, `TestControlPaneCancellationReachesLocalHTTPSService`, `TestControlPaneCancellationReachesLocalDiscoveryService`, `TestControlPaneCompletionWinsCancellationRace`, `TestControlPaneCancelActionIsVisibleAndClickable`, `TestControlPaneQuitConfirmationWaitsForActiveRun`, `TestControlPaneRejectsStaleAndDuplicateRunResults` |
| Honest progress, bounded log, follow/unread, overflow, privacy, and invalid Start retention | `TestExecutionShowsRequestedOperationAndEventHistory`, `TestExecutionDiscoveryEventsPauseResumeAndOverflow`, `TestExecutionHTTPSFixtureHistoryPrivacyAndNavigation`, `TestExecutionInvalidStartPreservesHistoryAndStaleResultIsIgnored` |
| Canonical report sections, pending/partial/failure states, full-content search and collapse | `TestReportSectionsProjectCanonicalFailureDetails`, `TestReportSearchFindsCollapsedDiscoveryAttemptAndSurvivesResize`, `TestReportSearchCountsEveryLiteralOccurrence`, `TestReportSearchNextRevealsTheNextMatchingDiscoveryAttempt`, `TestReportCollapseStateSurvivesTabsAndResize`, `TestReportTabExplainsPendingHTTPSReportTruthfully`, `TestReportTabExplainsPendingDiscoveryWithoutInventingObservations` |
| Complete privacy-aware Markdown, overwrite cancellation, permissions, and deterministic failures | `TestControlPaneExportsHTTPSReportThroughFocusedAction`, `TestControlPaneCanExportFailedHTTPSReport`, `TestControlPaneCanExportPartialDiscoveryReport`, `TestExportControlsAreAccessibleAndCaptureNavigation`, `TestExportMouseOptionsAndCancellation`, `TestExportOverwriteConfirmationCapturesPasteAndEscape`, `TestExportRequiresOverwriteApprovalAndReportsErrors`, `TestExportOverwriteRestrictsExistingFileBeforeWriting`, `TestControlPaneReportsActualExportWriteFailure`, `TestExportReportsWriteFailureAfterTruncation` |
| Real Config → Execution → Report fixture journey | `TestControlPaneHTTPSFixtureTabJourney`; manual tmux flow below |

All three policy values remain separately editable and persisted. Explanations
describe the current runtime coupling; no toggle silently changes another.
Report serialization remains independent of rendered, collapsed, searched, or
scrolled terminal content.

### Numbered acceptance scenario index

Numbers refer to the acceptance scenarios in the three linked decisions above.
Test names are in `internal/tui` unless another package is specified. Rows
combine automated production checks with the terminal observations below; no
single test is claimed to cover every detail in a row.

| Navigation | Production evidence |
|---|---|
| 1. Minimum layout and form traversal | `TestControlPaneFitsMinimumTerminal`, `TestConfigurationFocusFollowsVisibleOrder` |
| 2. Legacy keyboard and tab-strip fallback | `TestControlPaneTabsSupportFunctionKeysAndFocusedKeyboardNavigation`; tmux and direct-terminal reports below |
| 3. Retained state, local keys, modal capture | `TestControlPaneKeyboardNavigationKeepsHorizontalEditing`, `TestCapabilitySelectorCapturesTabSwitchAndRestoresLauncherFocus`, `TestPersistenceAndExportDialogsCaptureMouseClicks` |
| 4. Wheel, keyboard scrolling, overflow | `TestControlPaneMouseSelectsTabsAndWheelScrollKeepsKeyboardFocus`, `TestPageKeysScrollTheActivePaneWithoutChangingFocus`, `TestExecutionDiscoveryEventsPauseResumeAndOverflow`; user mouse report below |
| 5. Shrink and restore during work | `TestControlPaneAreaNavigationAndResizeDoNotCancelRun`, `TestReportCollapseStateSurvivesTabsAndResize`; tmux and direct-terminal reports below |
| 6. Run navigation without focus stealing | `TestControlPaneHTTPSFixtureTabJourney`, `TestControlPaneCancelsHTTPSAfterNavigatingAway`, `TestControlPaneCompletionWinsCancellationRace` |
| 7. No-color cues and help | `TestPlainTextKeepsTabFocusAndOutcomesDistinct`, `TestContextualHelpCapturesNavigationAndEscRestoresSelectedTab`; tmux and direct-terminal reports below |

| Configuration | Production evidence |
|---|---|
| 1. Visible modes and reachable inventory | `TestConfigurationShowsEveryOfferModeAndFullSelectionSummary`, `TestConfigurationFocusFollowsVisibleOrder`, `TestOfferModeMouseControlsAreReachable`; inventory table above |
| 2. Default, retained choices, snapshots, empty explicit | `TestOfferModeKeyboardChangesPreserveChoicesAndSnapshot`, `TestUnavailableBackendDoesNotInventDefaultVersionSnapshot`, `TestHTTPSVersionSelectionRequiresAtLeastOneVersion` |
| 3. Filter, Apply, and Cancel | `TestVersionSelectorKeyboardFilteringRetainsHiddenChoices`, `TestVersionSelectorCancelDiscardsDraft`, `TestOfferEditorCancelReturnsToItsButtonWithoutRevertingMode` |
| 4. Availability and retained settings | `TestSignatureSelectorRetainsChoicesAcrossBackendAndDefaultMode`, `TestTLS13CipherSuiteSelectionIsInactiveOutsideTLS13`, `TestPolicyUnavailableGroupRemainsSelectedAndCannotStart` |
| 5. Invalid drafts and submission | `TestInvalidStartFocusesAndShowsTheFirstRelevantField`, `TestControlPaneInvalidStartPreservesPreviousReport`, `TestControlPaneSaveRequiresOverwriteConfirmationAndShowsFilesystemErrors` |
| 6. Save/load, overwrite, and discard | `TestControlPaneSavesAndLoadsHTTPSConfigurationWithoutRunning`, `TestControlPaneDirtyLoadRequiresDiscardConfirmation`, `TestControlPaneInvalidLoadPreservesDraft` |
| 7. Embedded CA and replacement | `TestControlPaneHTTPSFixtureTabJourney`, `TestControlPaneCAReplacementFailurePreservesEmbeddedMaterial`, `TestControlPaneSavingFileCAKeepsMaterialWhenSourceDisappears` |
| 8. Separate policy values and coupling | `TestConfigurationPresentsSeparateBooleanPolicyControls`, `TestControlPaneRoundTripsRetainedSelections`, `TestCipherSelectionRequiresSharedLegacyOptIn` |
| 9. Imported constraints and fixed non-controls | `TestLoadedExplicitVersionsRequireStartForEachOperationAndBackend`, `TestVersionSelectionRoundTripRetainsInactiveExplicitChoices` in `internal/testconfig`, `TestDiscoveryAuthorizationWarningIsVisibleBeforeStartAtMinimumSize`; inventory notes above |

| Execution/report | Production evidence |
|---|---|
| 1. Snapshot, locks, invalid and valid Start | `TestControlPaneHTTPSFixtureTabJourney`, `TestControlPanePersistenceIsLockedDuringRun`, `TestExecutionInvalidStartPreservesHistoryAndStaleResultIsIgnored` |
| 2. Honest activity and partial results | `TestExecutionShowsRequestedOperationAndEventHistory`, `TestControlPaneShowsDiscoveryProgress`, `TestControlPaneCancellationReachesLocalDiscoveryService` |
| 3. Cancellation, races, and stale messages | `TestControlPaneCancellationReachesLocalHTTPSService`, `TestControlPaneCancellationReachesLocalDiscoveryService`, `TestControlPaneCompletionWinsCancellationRace`, `TestControlPaneRejectsStaleAndDuplicateRunResults` |
| 4. Active-run quit and focus | `TestControlPaneQuitConfirmationWaitsForActiveRun`, `TestControlPaneHTTPSFixtureTabJourney` |
| 5. Log follow, overflow, and privacy | `TestExecutionDiscoveryEventsPauseResumeAndOverflow`, `TestExecutionHTTPSFixtureHistoryPrivacyAndNavigation` |
| 6. Report at supported sizes and no color | `TestLongReportStaysWithinMinimumTerminalHeight`, `TestReportViewFallsBackToPlainTextWhenNoColorIsSet`, `TestHTTPSReportShowsQualifiedTLSValuesAndHTTPFailureStage` |
| 7. Full-content search and navigation | `TestReportSearchFindsCollapsedDiscoveryAttemptAndSurvivesResize`, `TestReportSearchCountsEveryLiteralOccurrence`, `TestReportSectionNavigationAndSearchFeedback` |
| 8. Complete privacy-aware export | `TestControlPaneExportsHTTPSReportThroughFocusedAction`, `TestExportRealHTTPSReportWithBothPrivacyChoices`, `TestControlPaneCancellationReachesLocalDiscoveryService`, `TestExportShowsErrorsAndResetsOptIns` |
| 9. Overwrite, cancellation, and write failures | `TestControlPaneExportConfirmsOverwriteAndReportsFilesystemErrors`, `TestExportMouseOptionsAndCancellation`, `TestControlPaneReportsActualExportWriteFailure`, `TestExportReportsWriteFailureAfterTruncation` in `internal/report` |

## Recorded controlled-fixture walkthrough

Environment: Docker Hardened Images / Debian 13 (x86-64), Linux
`7.0.14-sailor.9-x86_64-4k`, Go `1.27.5`, tmux `3.5a`, and OpenSSL
`3.5.10`. The fixture served only loopback HTTPS on `127.0.0.1:18443` and
delayed its TLS handshake to make the pending state observable. No public
target was contacted.

Commands and observations:

- `go test -mod=readonly ./...` — passed.
- `go vet ./...` — passed.
- `CGO_ENABLED=1 go test -mod=readonly -tags openssl -count=1 ./...` — passed
  with matching OpenSSL 3.5.10 headers/runtime. This is source-level validation,
  not packaged-artifact or target-host evidence.
- tmux pane `80x25`, `extended-keys=off`: loaded a saved configuration with
  embedded custom CA material, deleted the original CA file, and confirmed the
  UI reported that embedded material did not require its source file. Start
  verified HTTPS successfully (HTTP 200) after the source file was removed.
- Navigated Config → Execution → Report with F2/F3/F4. During a real HTTPS
  request, Execution showed the immutable URL/backend, indeterminate status,
  elapsed time, and timestamped start/end events; returning to Execution after
  a Config tab visit preserved the run view.
- Resized an active run from `80x25` to `70x20`; resize guidance appeared and
  stated that the active operation continued. Enlarged to `100x32`; Execution
  returned with the same active run and it completed successfully.
- With `NO_COLOR=1` and tmux `extended-keys=off`, confirmed text markers
  distinguished active/focused tabs, used Tab → Left/Right → Enter for the
  ordinary-key tab-strip fallback, and switched with F4.
- Exported canonical Markdown with default privacy: query value masked,
  response-header value omitted, body omitted, file mode `0600`.
- Exported again with both sensitive-value options enabled: the test query and
  fixture response-header value appeared; response body remained omitted.
- Declined overwrite of an existing export; its SHA-256 was unchanged.

The assistant could not perform a direct-terminal walkthrough: command
stdin/stdout were not TTYs and `TMUX` was unset outside the controlled tmux
session. Native package/artifact checks on Ubuntu, Omarchy, or ARM64 are outside
this source-level run and remain governed by
`docs/evidence/issue-67-release-matrix.md`.

## Follow-up discovery cancellation integration

The real production discovery service was exercised through the control pane
against a loopback TLS fixture. The first handshake completed, the second was
held open, and Ctrl+X returned a cancelled result retaining the first accepted
observation. The actual partial report was searched and exported with its URL
query masked. `go test -mod=readonly ./internal/tui -run
'^TestControlPaneCancellationReachesLocalDiscoveryService$' -count=20
-timeout=60s` passed. A temporary mutation disconnecting the service context
from cancellation made the same test fail; it was reverted before validation.

On Linux x86-64 with Go 1.27.5 and OpenSSL 3.5.10, the following also passed:
`TMPDIR="$PWD/.tmp" go test -mod=readonly ./...`,
`CGO_ENABLED=1 TMPDIR="$PWD/.tmp" go test -mod=readonly -tags openssl -count=1 ./...`,
`TMPDIR="$PWD/.tmp" go test -mod=readonly -race ./internal/tui -run
'^TestControlPaneCancellationReachesLocal(Discovery|HTTPS)Service$' -count=3`,
`TMPDIR="$PWD/.tmp" go vet -mod=readonly ./...`, `git diff --check`, and a
`gofmt -l` check on the changed Go file. After adding the actual partial-report
export, `TMPDIR="$PWD/.tmp" go test -mod=readonly ./internal/tui -run
'^TestControlPaneCancellationReachesLocalDiscoveryService$' -count=20
-timeout=90s` and the same test with `-race -count=3` also passed.

The user later reported PASS for 80x25 and larger layouts, active-run
shrink/recovery, keyboard tab fallback and F2/F3/F4, no-color and inherited
background, cursor/editing and scrolling, selector Apply/Cancel focus, and
navigation while a run completes. On clarification, the user said this
walkthrough was inside tmux; the terminal emulator and version were not
provided at that time.

The user subsequently reported PASS outside tmux in foot 1.28.0
(`Sep 08 2026`, branch `makepkg`; `+pgo +ime +graphemes +toplevel-tag +blur
-assertions`) for the same listed scenarios. The user also confirmed that their
previous mouse navigation test covered both click targets and wheel scrolling
in direct foot and tmux; no separate mouse walkthrough was requested. These
are user-reported results, not an assistant-observed walkthrough.

## Follow-up integrated journey and race

`TestControlPaneHTTPSFixtureTabJourney` edits an explicit TLS version offer and
a policy, saves custom CA material, removes the original CA file, loads the
saved configuration into a fresh control pane, and starts the real HTTPS
service against loopback. It navigates between tabs while the request is held,
verifies the TLS 1.2 connection and certificate, searches the resulting report,
and exports it with default URL-query and header-value privacy.

`TestControlPaneCompletionWinsCancellationRace` queues a successful service
result, requests cancellation before delivering it, and verifies that the
actual success remains successful without stealing focus. A temporary mutation
that always labelled this race cancelled made the test fail and was reverted.

On the environment above, the following passed after these changes:

- `TMPDIR="$PWD/.tmp" go test -mod=readonly ./...`
- `CGO_ENABLED=1 TMPDIR="$PWD/.tmp" go test -mod=readonly -tags openssl -count=1 ./...`
- `TMPDIR="$PWD/.tmp" go test -mod=readonly -race ./internal/tui -run '^TestControlPane(HTTPSFixtureTabJourney|CompletionWinsCancellationRace|CancellationReachesLocalHTTPSService|CancellationReachesLocalDiscoveryService)$' -count=2`
- `TMPDIR="$PWD/.tmp" go vet -mod=readonly ./...`, `git diff --check`, and
  `gofmt -l` on the changed Go files.
