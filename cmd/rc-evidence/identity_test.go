package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequiredCandidateIdentityCannotBeSubstituted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.json")
	data := `{"target":"omarchy-amd64","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if run([]string{"-require", "ubuntu-24.04-amd64", strings.Repeat("b", 40), path}, &output) == 0 {
		t.Fatal("mismatched target and revision must block")
	}
	if !strings.Contains(output.String(), "candidate identity") {
		t.Fatalf("missing identity mismatch: %s", output.String())
	}
}
