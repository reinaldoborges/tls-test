// Command rc-evidence checks evidence completeness, not release approval.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type fileRef struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type check struct {
	ID          string    `json:"id"`
	Result      string    `json:"result"`
	Command     string    `json:"command"`
	Observation string    `json:"observation"`
	Evidence    []fileRef `json:"evidence"`
}

type manifest struct {
	Target      string  `json:"target"`
	Revision    string  `json:"revision"`
	Artifact    fileRef `json:"artifact"`
	Date        string  `json:"date"`
	Environment string  `json:"environment"`
	Checks      []check `json:"checks"`
}

func template(target string) (manifest, bool) {
	switch target {
	case "ubuntu-24.04-amd64", "omarchy-amd64", "linux-arm64-image":
	default:
		return manifest{}, false
	}
	m := manifest{Target: target}
	for _, id := range []string{"platform.install", "platform.runtime", "platform.policy", "platform.failures", "platform.tui-export"} {
		m.Checks = append(m.Checks, check{ID: id, Evidence: []fileRef{}})
	}
	for _, backend := range []string{"go", "openssl"} {
		for _, id := range []string{"offers", "reports", "discovery", "trust", "http", "limits", "pqc"} {
			m.Checks = append(m.Checks, check{ID: backend + "." + id, Evidence: []fileRef{}})
		}
	}
	return m, true
}

func validHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func verifyFile(dir string, ref fileRef) error {
	if strings.TrimSpace(ref.Path) == "" || !validHex(ref.SHA256, 64) {
		return fmt.Errorf("path and SHA-256 are required")
	}
	path := ref.Path
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("%s is not a nonempty regular file", ref.Path)
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return err
	}
	if !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), ref.SHA256) {
		return fmt.Errorf("%s SHA-256 mismatch", ref.Path)
	}
	return nil
}

func run(args []string, out io.Writer) int {
	if len(args) == 2 && args[0] == "-template" {
		m, ok := template(args[1])
		if !ok {
			fmt.Fprintln(out, "BLOCKED: unknown target")
			return 1
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(m); err != nil {
			return 1
		}
		return 0
	}
	var expectedTarget, expectedRevision string
	if len(args) == 4 && args[0] == "-require" {
		expectedTarget, expectedRevision = args[1], args[2]
		if _, ok := template(expectedTarget); !ok || !validHex(expectedRevision, 40) {
			fmt.Fprintln(out, "BLOCKED: invalid required candidate identity")
			return 1
		}
		args = args[3:]
	}
	if len(args) != 1 {
		fmt.Fprintln(out, "BLOCKED: usage: rc-evidence [-template target | -require target revision evidence.json | evidence.json]")
		return 1
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintf(out, "BLOCKED: %v\n", err)
		return 1
	}
	var m manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		fmt.Fprintf(out, "BLOCKED: invalid manifest: %v\n", err)
		return 1
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		fmt.Fprintln(out, "BLOCKED: extra data in manifest")
		return 1
	}
	required, ok := template(m.Target)
	if !ok {
		fmt.Fprintln(out, "BLOCKED: unknown target")
		return 1
	}
	blocked := false
	fail := func(format string, values ...any) {
		blocked = true
		fmt.Fprintf(out, "BLOCKED: "+format+"\n", values...)
	}
	if expectedTarget != "" && (m.Target != expectedTarget || !strings.EqualFold(m.Revision, expectedRevision)) {
		fail("candidate identity does not match required target and revision")
	}
	if !validHex(m.Revision, 40) {
		fail("source revision must be a full Git object ID")
	}
	if _, err := time.Parse("2006-01-02", m.Date); err != nil {
		fail("date must be YYYY-MM-DD")
	}
	if strings.TrimSpace(m.Environment) == "" {
		fail("environment is required")
	}
	dir := filepath.Dir(args[0])
	if err := verifyFile(dir, m.Artifact); err != nil {
		fail("candidate artifact: %v", err)
	}
	expected := make(map[string]bool)
	for _, c := range required.Checks {
		expected[c.ID] = true
	}
	seen := make(map[string]bool)
	for _, c := range m.Checks {
		if !expected[c.ID] || seen[c.ID] {
			fail("unknown or duplicate check %q", c.ID)
			continue
		}
		seen[c.ID] = true
		if c.Result != "pass" {
			fail("%s result is %q", c.ID, c.Result)
		}
		if strings.TrimSpace(c.Command) == "" || strings.TrimSpace(c.Observation) == "" {
			fail("%s requires command and observation", c.ID)
		}
		if len(c.Evidence) == 0 {
			fail("%s requires evidence", c.ID)
		}
		for _, ref := range c.Evidence {
			if err := verifyFile(dir, ref); err != nil {
				fail("%s evidence: %v", c.ID, err)
			}
		}
	}
	for _, c := range required.Checks {
		if !seen[c.ID] {
			fail("missing check %s", c.ID)
		}
	}
	if blocked {
		return 1
	}
	fmt.Fprintln(out, "Evidence structure and file hashes complete; not release approval. Independent native review is required.")
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
