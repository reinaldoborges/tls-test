package main

import (
	"fmt"
	"io"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/tui"
)

func newModel() tea.Model {
	return tui.NewControlPaneModel(nil)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: tls-test")
		return 2
	}
	program := tea.NewProgram(newModel())
	if _, err := program.Run(); err != nil {
		fmt.Fprintln(stderr, "terminal application failed:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args, os.Stdout, os.Stderr))
}
