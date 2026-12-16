package main

import (
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/tui"
)

func main() {
	program := tea.NewProgram(tui.NewModel(httpscheck.NewService()))
	if _, err := program.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "terminal application failed:", err)
		os.Exit(1)
	}
}
