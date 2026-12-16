package main

import (
	"flag"
	"fmt"
	"os"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/tui"
)

func main() {
	controlPane := flag.Bool("control-pane", false, "start the temporary, limited HTTPS control pane")
	flag.Parse()

	service := httpscheck.NewService()
	var model tea.Model = tui.NewModel(service)
	if *controlPane {
		model = tui.NewControlPaneModel(service)
	}
	program := tea.NewProgram(model)
	if _, err := program.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "terminal application failed:", err)
		os.Exit(1)
	}
}
