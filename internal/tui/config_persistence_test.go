package tui

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/testconfig"
)

func TestLoadingConfigurationOnlyPopulatesInputsAndRepeatsOptOutWarning(t *testing.T) {
	config := testconfig.Config{
		FormatVersion:     testconfig.CurrentFormatVersion,
		Operation:         testconfig.DiscoveryOperation,
		URL:               "https://example.test/path?token=secret",
		TrustPolicy:       testconfig.TrustUnverified,
		TLS:               testconfig.TLSSettings{Minimum: "1.2", Maximum: "1.3", Groups: "X25519"},
		DiscoveryVersions: "1.2,1.3",
	}
	path := filepath.Join(t.TempDir(), "reuse.json")
	if err := testconfig.Save(path, config, false); err != nil {
		t.Fatal(err)
	}

	service := &discoveryTestService{}
	model := NewModel(service)
	updated, _ := model.Update(tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl})
	model = updated.(Model)
	model.persistence.path.SetValue(path)
	updated, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)

	if service.calls != 0 || service.discoveryCalls != 0 {
		t.Fatalf("loading started network activity: HTTPS=%d discovery=%d", service.calls, service.discoveryCalls)
	}
	if model.input.Value() != config.URL || model.trust != trustUnverified ||
		model.tlsInputs[0].Value() != "1.2" || model.tlsInputs[5].Value() != "X25519" ||
		model.tlsInputs[7].Value() != "1.2,1.3" {
		t.Fatalf("loaded editable inputs do not match configuration: %+v", model)
	}
	if view := model.content(); !strings.Contains(view, "WARNING: certificate and hostname verification are disabled") {
		t.Fatalf("verification opt-out warning did not recur after load: %s", view)
	}
}

func TestSavingWarnsAndRequiresOverwriteConfirmation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.json")
	first := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion,
		Operation:     testconfig.HTTPSOperation,
		URL:           "https://before.test/",
		TrustPolicy:   testconfig.TrustSystem,
	}
	if err := testconfig.Save(path, first, false); err != nil {
		t.Fatal(err)
	}
	service := &testService{}
	model := NewModel(service)
	model.input.SetValue("https://after.test/?token=secret")

	updated, _ := model.Update(tea.KeyPressMsg{Code: 'o', Mod: tea.ModCtrl})
	model = updated.(Model)
	if !strings.Contains(model.content(), "URLs and queries may contain sensitive data") {
		t.Fatalf("save warning missing: %s", model.content())
	}
	model.persistence.path.SetValue(path)
	updated, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	if !strings.Contains(model.content(), "Overwrite") {
		t.Fatalf("overwrite confirmation missing: %s", model.content())
	}
	loaded, err := testconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.URL != first.URL {
		t.Fatal("existing configuration changed before overwrite confirmation")
	}
	updated, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	loaded, err = testconfig.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.URL != "https://after.test/?token=secret" {
		t.Fatalf("confirmed save URL = %q", loaded.URL)
	}
	if service.calls != 0 {
		t.Fatal("saving unexpectedly started a network request")
	}
}

func TestPersistenceConfirmationDoesNotEditFormOnPaste(t *testing.T) {
	path := filepath.Join(controlPaneTestDirectory(t), "existing.json")
	config := testconfig.Config{
		FormatVersion: testconfig.CurrentFormatVersion, Operation: testconfig.HTTPSOperation,
		URL: "https://before.test/", TrustPolicy: testconfig.TrustSystem,
	}
	if err := testconfig.Save(path, config, false); err != nil {
		t.Fatal(err)
	}
	model := NewModel(&testService{})
	model.input.SetValue("https://after.test/")
	next, _ := model.Update(tea.KeyPressMsg{Code: 'o', Mod: tea.ModCtrl})
	model = next.(Model)
	model.persistence.path.SetValue(path)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(Model)
	next, _ = model.Update(tea.PasteMsg{Content: "unexpected"})
	model = next.(Model)
	next, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = next.(Model)
	saved, err := testconfig.Load(path)
	if err != nil || model.input.Value() != saved.URL || model.configurationDirty() {
		t.Fatalf("confirmation changed form after snapshot: URL=%q saved=%q error=%v", model.input.Value(), saved.URL, err)
	}
}

func TestSavingSurfacesFilesystemErrors(t *testing.T) {
	model := NewModel(&testService{})
	model.input.SetValue("https://example.test/")
	updated, _ := model.Update(tea.KeyPressMsg{Code: 'o', Mod: tea.ModCtrl})
	model = updated.(Model)
	model.persistence.path.SetValue(filepath.Join(t.TempDir(), "missing", "config.json"))
	updated, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	if !strings.Contains(model.content(), "could not create configuration") {
		t.Fatalf("filesystem error was not surfaced: %s", model.content())
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(model.persistence.path.Value()), "config.json")); !os.IsNotExist(err) {
		t.Fatalf("configuration unexpectedly exists: %v", err)
	}
}

func TestSavingCanSelectDiscoveryWithoutStartingIt(t *testing.T) {
	service := &discoveryTestService{}
	model := NewModel(service)
	model.input.SetValue("https://example.test/")
	model.tlsInputs[7].SetValue("1.2")
	updated, _ := model.Update(tea.KeyPressMsg{Code: 'p', Mod: tea.ModCtrl})
	model = updated.(Model)
	path := filepath.Join(t.TempDir(), "discovery.json")
	updated, _ = model.Update(tea.KeyPressMsg{Code: 'o', Mod: tea.ModCtrl})
	model = updated.(Model)
	model.persistence.path.SetValue(path)
	updated, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	config, err := testconfig.Load(path)
	if err != nil {
		t.Fatalf("could not load saved profile (status %q): %v", model.persistence.status, err)
	}
	if config.Operation != testconfig.DiscoveryOperation || config.DiscoveryVersions != "1.2" {
		t.Fatalf("saved discovery configuration = %#v", config)
	}
	if service.calls != 0 || service.discoveryCalls != 0 {
		t.Fatal("saving a discovery configuration started a network operation")
	}
}

func TestLoadedCAIsReusedWithoutItsOriginalFile(t *testing.T) {
	ca := persistenceTestCA(t)
	source := filepath.Join(t.TempDir(), "original-ca.pem")
	if err := os.WriteFile(source, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	config := testconfig.Config{
		FormatVersion:   testconfig.CurrentFormatVersion,
		Operation:       testconfig.HTTPSOperation,
		URL:             "https://example.test/",
		TrustPolicy:     testconfig.TrustCustomOnly,
		AdditionalCAPEM: ca,
	}
	path := filepath.Join(t.TempDir(), "embedded.json")
	if err := testconfig.Save(path, config, false); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}

	service := &testService{}
	model := NewModel(service)
	updated, _ := model.Update(tea.KeyPressMsg{Code: 'r', Mod: tea.ModCtrl})
	model = updated.(Model)
	model.persistence.path.SetValue(path)
	updated, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	model = updated.(Model)
	if service.calls != 0 {
		t.Fatal("loading configuration started a network request")
	}
	model.focused = len(model.tlsInputs) + 1
	model.caInput.Focus()
	updated, _ = model.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
	model = updated.(Model)
	if !model.hasEmbeddedCA {
		t.Fatal("moving the CA input cursor discarded embedded CA bytes")
	}
	_, command := model.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	if command == nil {
		t.Fatal("explicit HTTPS action was not scheduled")
	}
	command()
	if service.calls != 1 || !bytes.Equal(service.config.AdditionalCAPEM, ca) {
		t.Fatal("reused configuration did not pass its embedded CA to the service")
	}
}

func TestSavingResolvesCAFileAndResavesEmbeddedCA(t *testing.T) {
	ca := persistenceTestCA(t)
	dir := t.TempDir()
	source := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(source, ca, 0o600); err != nil {
		t.Fatal(err)
	}
	model := NewModel(&testService{})
	model.input.SetValue("https://example.test/")
	model.trust = trustCustomOnly
	model.caInput.SetValue(source)
	config, err := model.configurationForSave()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(config.AdditionalCAPEM, ca) {
		t.Fatal("save did not embed CA file contents")
	}
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	model.applyInputSnapshot(snapshotFromTestConfig(config))
	if model.caInput.Value() != "" {
		t.Fatalf("loaded CA display = %q", model.caInput.Value())
	}
	resaved, err := model.configurationForSave()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(resaved.AdditionalCAPEM, ca) {
		t.Fatal("resave did not retain embedded CA")
	}
}

func persistenceTestCA(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "TUI portable test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
