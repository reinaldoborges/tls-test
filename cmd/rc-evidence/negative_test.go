package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMissingDuplicateAndSkippedChecksBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.json")
	data := `{"target":"omarchy-amd64","checks":[
		{"id":"go.offers","result":"skip"},
		{"id":"go.offers","result":"pass"},
		{"id":"invented","result":"pass"}
	]}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if run([]string{path}, &output) == 0 {
		t.Fatal("incomplete or skipped checks must block")
	}
	for _, text := range []string{
		`go.offers result is "skip"`,
		`unknown or duplicate check "go.offers"`,
		`unknown or duplicate check "invented"`,
		`missing check openssl.offers`,
	} {
		if !strings.Contains(output.String(), text) {
			t.Errorf("missing %q in %s", text, output.String())
		}
	}
}
