package tui

import (
	"crypto/tls"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
)

func TestInputSnapshotProjectsHTTPSConfiguration(t *testing.T) {
	model := NewModel(&testService{})
	model.input.SetValue("https://example.test/")
	model.trust = trustCustomOnly
	options := httpscheck.TLSOptions{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, DisableHybrid: true}

	config := model.inputSnapshot(options).httpsConfig()

	if config.URL != "https://example.test/" || config.TLS.MinVersion != tls.VersionTLS13 ||
		config.TLS.MaxVersion != tls.VersionTLS13 || !config.TLS.DisableHybrid ||
		!config.TrustOnlyCustomRoots || config.SkipVerification ||
		!config.CustomCARequested {
		t.Fatalf("snapshot did not preserve HTTPS inputs: %+v", config)
	}
}

func TestInputSnapshotProjectsReportWithoutCustomCABytes(t *testing.T) {
	model := NewModel(&testService{})
	model.input.SetValue("https://example.test/")
	model.trust = trustSystemAndCustom
	model.embeddedCAPEM = []byte("private certificate contents")
	model.hasEmbeddedCA = true

	config := model.inputSnapshot(httpscheck.TLSOptions{}).httpsConfig()
	if !config.CustomCARequested || len(config.AdditionalCAPEM) != 0 {
		t.Fatalf("report projection must record custom CA presence without bytes: %+v", config)
	}
	output, err := report.HTTPS(config, httpscheck.Result{}, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output, `"CustomCARequested": true`) ||
		strings.Contains(output, "private certificate contents") ||
		strings.Contains(output, "AdditionalCAPEM") {
		t.Fatalf("report did not preserve CA presence privately: %s", output)
	}
}
