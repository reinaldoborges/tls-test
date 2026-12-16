package main

import (
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/tui"
)

func newModel(service tui.Service) tea.Model {
	return tui.NewControlPaneModel(service)
}

func main() {
	service := httpscheck.NewService()
	program := tea.NewProgram(newModel(service))
	if _, err := program.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "terminal application failed:", err)
		os.Exit(1)
	}
}
