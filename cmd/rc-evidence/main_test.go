package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncompleteEvidenceBlocksTarget(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.json")
	if err := os.WriteFile(path, []byte(`{"target":"ubuntu-24.04-amd64"}`), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if code := run([]string{path}, &output); code == 0 {
		t.Fatal("incomplete evidence must not pass")
	}
	if !strings.Contains(output.String(), "BLOCKED") {
		t.Fatalf("missing blocking status: %s", output.String())
	}
}

func TestTemplateIncludesRequiredBackendCases(t *testing.T) {
	var output bytes.Buffer
	if code := run([]string{"-template", "ubuntu-24.04-amd64"}, &output); code != 0 {
		t.Fatalf("template failed: %s", output.String())
	}
	var m struct {
		Target string `json:"target"`
		Checks []struct {
			ID string `json:"id"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(output.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.Target != "ubuntu-24.04-amd64" {
		t.Fatalf("unexpected target %q", m.Target)
	}
	found := map[string]bool{}
	for _, check := range m.Checks {
		found[check.ID] = true
	}
	for _, id := range []string{"go.offers", "openssl.offers", "go.pqc", "openssl.pqc", "platform.runtime"} {
		if !found[id] {
			t.Errorf("template omitted %s", id)
		}
	}
}

func TestCompleteEvidenceAndTamperedLog(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "candidate"), []byte("candidate"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "log"), []byte("observations"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if run([]string{"-template", "linux-arm64-image"}, &output) != 0 {
		t.Fatal(output.String())
	}
	var m map[string]any
	if err := json.Unmarshal(output.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	m["revision"] = strings.Repeat("a", 40)
	m["artifact"] = map[string]any{"path": "candidate", "sha256": digest("candidate")}
	m["environment"] = "native ARM64, runtime and provider versions, trust and policy"
	m["date"] = "2026-12-23"
	for _, v := range m["checks"].([]any) {
		c := v.(map[string]any)
		c["result"] = "pass"
		c["command"] = "run controlled fixture"
		c["observation"] = "observed result"
		c["evidence"] = []any{map[string]any{"path": "log", "sha256": digest("observations")}}
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "evidence.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if run([]string{path}, &output) != 0 {
		t.Fatalf("complete evidence rejected: %s", output.String())
	}
	if !strings.Contains(output.String(), "not release approval") {
		t.Fatalf("missing review caveat: %s", output.String())
	}
	output.Reset()
	if run([]string{"-require", "linux-arm64-image", strings.Repeat("a", 40), path}, &output) != 0 {
		t.Fatalf("matching candidate identity rejected: %s", output.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "log"), []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if run([]string{path}, &output) == 0 || !strings.Contains(output.String(), "BLOCKED") {
		t.Fatalf("tampered evidence did not block: %s", output.String())
	}
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("%x", sum)
}
