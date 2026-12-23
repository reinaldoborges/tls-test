package main

import (
	"fmt"
	"io"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/tui"
)

func newModel(service tui.Service) tea.Model {
	return tui.NewControlPaneModel(service)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 2 && args[1] == "--openssl-diagnostics" {
		info, err := httpscheck.OpenSSLRuntimeDiagnostics()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		fmt.Fprintln(stdout, info)
		return 0
	}
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: tls-test [--openssl-diagnostics]")
		return 2
	}
	service := httpscheck.NewService()
	program := tea.NewProgram(newModel(service))
	if _, err := program.Run(); err != nil {
		fmt.Fprintln(stderr, "terminal application failed:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}
