# TUI portability and Docker Go tooling

**Research date:** 2026-12-15
**Scope:** Feasibility and first-release guidance for Bubbles/Bubble Tea and reproducible Docker-based Go build/test tooling. This is a research note, not an implementation specification.

## Findings

### Versions and Go requirements

As checked on 2026-12-15, the latest stable Go release is **Go 1.27.5** ([official Go downloads](https://go.dev/dl/); the release data identifies 1.27.5 as stable). The latest tagged releases are [Bubble Tea v2.3.0](https://github.com/charmbracelet/bubbletea/releases/tag/v2.3.0) and [Bubbles v2.2.2](https://github.com/charmbracelet/bubbles/releases/tag/v2.2.2). Their tagged [`go.mod` files](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/go.mod) ([Bubbles](https://github.com/charmbracelet/bubbles/blob/v2.2.2/go.mod)) each declare `go 1.26.0`; therefore Go 1.27.5 meets their declared minimum. Both are v2 modules (`charm.land/bubbletea/v2`, `charm.land/bubbles/v2`), so use their v2 imports.

### Terminal and platform constraints

Bubble Tea is a Go TUI framework; Bubbles provides reusable UI components for it ([Bubble Tea README](https://github.com/charmbracelet/bubbletea/tree/v2.3.0#by-the-way)). The v2.3.0 source includes a Unix TTY implementation selected for Linux, macOS/Darwin and other Unix-like systems, and a distinct Windows implementation ([Unix](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/tty_unix.go), [Windows](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/tty_windows.go)). Both check whether input/output are terminals; on TTYs they set raw input mode. Windows additionally enables the console's virtual-terminal input/output modes. The Windows implementation explicitly does not support process suspension; the Unix one handles suspend/resume signals. This supports a Linux-first application and makes later macOS and Windows support plausible, but not identical in behavior.

These are terminal applications, not ordinary line-oriented commands. Interactive operation depends on an interactive terminal for keyboard input and rendering; non-TTY input/output follows a different path in the framework. Terminal escape-sequence and optional feature support also depends on the user's terminal emulator and multiplexer. The library's compatibility is not a guarantee that every terminal supports every feature; its README, for example, documents feature-specific terminal/protocol variation ([images](https://github.com/charmbracelet/bubbletea/tree/v2.3.0#images)). Keep the first release to ordinary keyboard-driven views and test it in a real Linux terminal. Defer advanced terminal features and platform-specific polish.

For later support, macOS is the lower-friction follow-on because Bubble Tea uses its Unix TTY path there. Windows is feasible but merits a separate acceptance pass for console/terminal behavior and lifecycle differences. Build and test on each target (or a real target runner); cross-compilation alone establishes that code compiles, not that TTY interactions behave correctly. The upstream workflow's OS/test details are delegated to a shared workflow, so it should not be read as proof of this project's target support ([upstream workflow](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/.github/workflows/build.yml)).

### Docker build/test workflow and reproducibility

Docker is suitable as the **toolchain/test environment**, not as a requirement to run the delivered TUI. A simple first setup can use a Go builder stage to run `go test ./...` and `go build`, with a separate export stage containing only the executable. BuildKit's [local exporter](https://docs.docker.com/build/exporters/local-tar/#local-and-tar-exporters) can copy that output to a host directory; the resulting executable is then run directly on the host. A Linux container produces a Linux executable, not a native macOS or Windows executable. For future releases, explicitly build target OS/architecture variants and test them on appropriate hosts. If CGO is enabled, include its target C toolchain and account for target libc/runtime dependencies; a pure-Go build with `CGO_ENABLED=0` avoids that extra dependency where the selected modules allow it.

Suggested policy:

1. Use the exact stable Go patch in the builder image (currently `golang:1.27.5-bookworm`; it is listed among the Docker Official Image's [supported Go tags](https://hub.docker.com/_/golang)), not `latest`. Pin its digest for release/CI reproducibility. Docker documents that tags can move and digest pinning fixes the selected image, at the cost of requiring intentional digest updates ([pin base image versions](https://docs.docker.com/build/building/best-practices/#pin-base-image-versions)).
2. Keep the Go module version declarations and `go.sum` under version control; use `go test -mod=readonly ./...` and `go mod verify` in CI. The `go` line is a minimum Go requirement, not a pin to one exact compiler; Go's automatic toolchain switching can download a newer compiler. Set `GOTOOLCHAIN=local` in the pinned builder so a mismatch fails rather than silently changing toolchains ([Go toolchain selection](https://go.dev/doc/toolchain), [module authentication/checksums](https://go.dev/ref/mod#authenticating)).
3. Use a Docker build stage for repeatable build/test commands, and export the binary with BuildKit's local exporter (or a dedicated host-mounted output directory). No runtime image, Docker daemon, or Go installation is needed for users to run the exported binary on a matching OS/architecture.
4. Treat “reproducible” as a controlled, auditable toolchain and dependency graph, not an unqualified promise of byte-identical executables. Exact image digest, Go version, source revision, module checksums and build flags make inputs explicit. `-trimpath` can remove host paths; `-buildvcs=false` avoids embedding varying VCS metadata when desired (Go build flags are documented in the [Go command reference](https://pkg.go.dev/cmd/go#hdr-Compile_packages_and_dependencies)). Update the Go patch and image digest deliberately to pick up security fixes.

The tradeoff is straightforward: pinning an exact patch and digest improves repeatability but does not automatically include newer Go/security updates. Make toolchain refreshes an explicit reviewed change that updates the exact version and digest together. Do not copy artifacts from the container image filesystem by relying on its runtime layout; use a named build/export stage and host output path.

## Recommendation for the map

**Feasible:** Start Linux-first with Bubble Tea/Bubbles v2 and a Go 1.27.5 (or newer reviewed patch) Docker builder; run the exported Linux binary on the host in a real terminal. The frameworks provide OS-specific terminal handling for Linux/macOS and Windows, so macOS can be assessed next and Windows later, but their different terminal paths make cross-platform claims contingent on target-specific testing. Keep Docker for consistent tests/builds, pin the complete toolchain and module inputs, and export—not containerize—the user-facing executable.

## Primary sources

- [Official Go downloads and release status](https://go.dev/dl/)
- [Bubble Tea v2.3.0 release](https://github.com/charmbracelet/bubbletea/releases/tag/v2.3.0), [tagged module requirements](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/go.mod), [Unix TTY implementation](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/tty_unix.go), [Windows TTY implementation](https://github.com/charmbracelet/bubbletea/blob/v2.3.0/tty_windows.go)
- [Bubbles v2.2.2 release](https://github.com/charmbracelet/bubbles/releases/tag/v2.2.2), [tagged module requirements](https://github.com/charmbracelet/bubbles/blob/v2.2.2/go.mod)
- [Go toolchain selection](https://go.dev/doc/toolchain), [Go module reference](https://go.dev/ref/mod), [Go build command reference](https://pkg.go.dev/cmd/go#hdr-Compile_packages_and_dependencies)
- [Docker Official Go image tags](https://hub.docker.com/_/golang), [Docker pinning guidance](https://docs.docker.com/build/building/best-practices/#pin-base-image-versions), [Docker local exporter](https://docs.docker.com/build/exporters/local-tar/#local-and-tar-exporters)
