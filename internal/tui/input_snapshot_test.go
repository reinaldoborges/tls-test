package tui

import (
	"crypto/tls"
	"reflect"
	"strings"
	"testing"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
	"github.com/reinaldoborges/tls-test/internal/report"
	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestInputSnapshotProjectsReusableConfiguration(t *testing.T) {
	model := NewModel(&testService{})
	model.input.SetValue("https://example.test/path?query=value")
	model.trust = trustCustomOnly
	model.configOperation = testconfig.DiscoveryOperation
	values := []string{"1.2", "1.3", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "true", "false", "X25519", "true", "1.2,1.3"}
	for i, value := range values {
		model.tlsInputs[i].SetValue(value)
	}
	ca := []byte("resolved CA PEM")
	want := testconfig.Config{
		FormatVersion:   testconfig.CurrentFormatVersion,
		Operation:       testconfig.DiscoveryOperation,
		Backend:         httpscheck.BackendGo,
		URL:             "https://example.test/path?query=value",
		TrustPolicy:     testconfig.TrustCustomOnly,
		AdditionalCAPEM: []byte("resolved CA PEM"),
		TLS: testconfig.TLSSettings{
			Minimum: "1.2", Maximum: "1.3", CipherSuites: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
			TLS13CipherSuiteMode: "default", SignatureMode: "default",
			AllowLegacy: "true", AllowInsecure: "false", Groups: "X25519", DisableHybrid: "true",
		},
		DiscoveryVersions: "1.2,1.3",
	}
	config := model.inputSnapshot(httpscheck.TLSOptions{}).testConfig(ca)
	ca[0] = 'X'
	if !reflect.DeepEqual(config, want) {
		t.Fatalf("saved projection = %#v; want %#v", config, want)
	}
}

func TestTLS13CipherSuiteSelectionSurvivesInputSnapshots(t *testing.T) {
	model := NewModel(&testService{})
	model.backend = httpscheck.BackendOpenSSL
	model.versionMode = "default"
	model.tls13CipherSuiteMode = "explicit"
	model.tls13CipherSuites = "TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256"
	model.tls13CipherSuiteInitialized = true
	model.tls13CipherSuiteSnapshot = true

	config := model.inputSnapshot(httpscheck.TLSOptions{}).testConfig(nil)
	want := testconfig.TLSSettings{
		VersionMode:                 "default",
		TLS13CipherSuiteMode:        "explicit",
		TLS13CipherSuites:           "TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256",
		TLS13CipherSuiteInitialized: true,
		TLS13CipherSuiteSnapshot:    true,
		SignatureMode:               "default",
	}
	if !reflect.DeepEqual(config.TLS, want) {
		t.Fatalf("snapshot settings = %#v; want %#v", config.TLS, want)
	}

	restored := NewModel(&testService{})
	restored.applyInputSnapshot(snapshotFromTestConfig(config))
	if restored.backend != httpscheck.BackendOpenSSL ||
		restored.tls13CipherSuiteMode != "explicit" ||
		restored.tls13CipherSuites != want.TLS13CipherSuites ||
		!restored.tls13CipherSuiteInitialized || !restored.tls13CipherSuiteSnapshot {
		t.Fatalf("restored TLS 1.3 suite selection = %+v", restored)
	}
}

func TestReusableConfigurationProjectsEditableInputs(t *testing.T) {
	for _, tc := range []struct {
		name        string
		ca          []byte
		placeholder string
	}{
		{name: "embedded CA", ca: []byte("certificate PEM"), placeholder: "[embedded CA certificates]"},
		{name: "no CA"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := testconfig.Config{
				FormatVersion:   testconfig.CurrentFormatVersion,
				Operation:       testconfig.DiscoveryOperation,
				Backend:         httpscheck.BackendGo,
				URL:             "https://example.test/",
				TrustPolicy:     testconfig.TrustSystemAndCustom,
				AdditionalCAPEM: append([]byte(nil), tc.ca...),
				TLS: testconfig.TLSSettings{
					Minimum: "1.2", Maximum: "1.3", CipherSuites: "suite",
					TLS13CipherSuiteMode: "default",
					AllowLegacy:          "true", AllowInsecure: "false", Groups: "X25519", DisableHybrid: "true",
				},
				DiscoveryVersions: "1.2,1.3",
			}
			snapshot := snapshotFromTestConfig(config)
			if len(config.AdditionalCAPEM) != 0 {
				config.AdditionalCAPEM[0] = 'X'
			}
			model := NewModel(&testService{})
			model.hasEmbeddedCA = true
			model.embeddedCAPEM = []byte("previous CA")
			model.caInput.SetValue("[embedded CA certificates]")
			model.applyInputSnapshot(snapshot)
			if model.caInput.Value() != tc.placeholder || model.hasEmbeddedCA != (len(tc.ca) > 0) {
				t.Fatalf("loaded CA input = %q, embedded = %t", model.caInput.Value(), model.hasEmbeddedCA)
			}
			got := model.inputSnapshot(httpscheck.TLSOptions{}).testConfig(model.embeddedCAPEM)
			config.AdditionalCAPEM = tc.ca
			config.TLS.SignatureMode = "default"
			if !reflect.DeepEqual(got, config) {
				t.Fatalf("round trip = %#v; want %#v", got, config)
			}
		})
	}
}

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

func TestInputSnapshotProjectsDiscoveryConfiguration(t *testing.T) {
	model := NewModel(&testService{})
	model.input.SetValue("https://example.test/")
	model.trust = trustCustomOnly
	model.tlsInputs[7].SetValue("1.2, 1.3")
	options := httpscheck.TLSOptions{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
		DisableHybrid: true,
	}

	config, err := model.inputSnapshot(options).discoveryConfig()
	if err != nil {
		t.Fatal(err)
	}
	if config.Config.URL != "https://example.test/" ||
		config.Config.TLS.MinVersion != tls.VersionTLS12 ||
		config.Config.TLS.MaxVersion != tls.VersionTLS13 ||
		!config.Config.TLS.DisableHybrid ||
		!config.Config.TrustOnlyCustomRoots ||
		config.Config.SkipVerification ||
		!config.Config.CustomCARequested {
		t.Fatalf("snapshot did not preserve discovery HTTPS inputs: %+v", config.Config)
	}
	if len(config.Versions) != 2 || config.Versions[0] != tls.VersionTLS12 || config.Versions[1] != tls.VersionTLS13 {
		t.Fatalf("discovery versions = %v, want TLS 1.2 and TLS 1.3", config.Versions)
	}
}

func TestInputSnapshotPreservesDiscoveryVersionErrors(t *testing.T) {
	model := NewModel(&testService{})
	model.tlsInputs[7].SetValue("1.2, 1.2 ")

	_, err := model.inputSnapshot(httpscheck.TLSOptions{}).discoveryConfig()
	if err == nil || err.Error() != `duplicate discovery version " 1.2 "` {
		t.Fatalf("snapshot discovery error = %v, want duplicate-version diagnostic", err)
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
