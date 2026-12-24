// Throwaway local OpenSSL ClientHello feasibility probe.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

type testCase struct {
	ID, Title, Min, Max, Cipher, Ciphersuites, Groups, Sigalgs string
	Disable12                                                  bool
}

type hello struct {
	LegacyVersion   string   `json:"legacy_version"`
	CipherSuites    []string `json:"cipher_suites"`
	Supported       []string `json:"supported_versions"`
	Groups          []string `json:"supported_groups"`
	Signatures      []string `json:"signature_schemes"`
	InitialKeyShare []string `json:"initial_key_shares"`
}

type result struct {
	Case           testCase `json:"case"`
	Setters        string   `json:"setters_and_memory"`
	MemoryExit     int      `json:"memory_exit"`
	Memory         *hello   `json:"memory_client_hello"`
	MemoryError    string   `json:"memory_parse_error,omitempty"`
	MemoryRecord   string   `json:"memory_record_hex"`
	WireCommand    []string `json:"loopback_command"`
	WireExit       int      `json:"loopback_exit"`
	WireError      string   `json:"loopback_stderr"`
	Wire           *hello   `json:"loopback_client_hello"`
	WireParseError string   `json:"loopback_parse_error,omitempty"`
	WireRecord     string   `json:"loopback_record_hex"`
	Match          *bool    `json:"parsed_fields_match"`
	Checks         []string `json:"request_checks"`
}

var cases = []testCase{
	{ID: "tls12", Title: "Single TLS 1.2 suite", Min: "TLSv1.2", Max: "TLSv1.2", Cipher: "ECDHE-RSA-AES128-GCM-SHA256"},
	{ID: "tls13", Title: "TLS 1.3 suites, groups and signatures", Min: "TLSv1.3", Max: "TLSv1.3", Ciphersuites: "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384", Groups: "P-256:P-384", Sigalgs: "rsa_pss_rsae_sha256:ecdsa_secp256r1_sha256"},
	{ID: "unknown", Title: "Unknown cipher alongside a valid cipher", Min: "TLSv1.2", Max: "TLSv1.2", Cipher: "ECDHE-RSA-AES128-GCM-SHA256:NOT_A_REAL_CIPHER"},
	{ID: "noncontiguous", Title: "TLS 1.1 and 1.3, excluding TLS 1.2", Min: "TLSv1.1", Max: "TLSv1.3", Disable12: true},
	{ID: "policy", Title: "Restrictive security level and TLS 1.2 suite", Min: "TLSv1.2", Max: "TLSv1.2", Cipher: "ECDHE-RSA-AES128-GCM-SHA256:@SECLEVEL=4"},
}

type reader struct{ data []byte }

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || len(r.data) < n {
		return nil, fmt.Errorf("truncated ClientHello")
	}
	value := r.data[:n]
	r.data = r.data[n:]
	return value, nil
}

func (r *reader) vector(width int) ([]byte, error) {
	prefix, err := r.take(width)
	if err != nil {
		return nil, err
	}
	n := 0
	for _, b := range prefix {
		n = n<<8 | int(b)
	}
	return r.take(n)
}

func words(data []byte) ([]string, error) {
	if len(data)%2 != 0 {
		return nil, fmt.Errorf("odd-length 16-bit list")
	}
	out := make([]string, 0, len(data)/2)
	for len(data) > 0 {
		out = append(out, fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(data)))
		data = data[2:]
	}
	return out, nil
}

func parse(data []byte) (*hello, error) {
	if len(data) < 9 || data[0] != 22 || data[5] != 1 {
		return nil, fmt.Errorf("no complete TLS ClientHello record")
	}
	recordLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+recordLen {
		return nil, fmt.Errorf("truncated TLS record")
	}
	handshakeLen := int(data[6])<<16 | int(data[7])<<8 | int(data[8])
	if handshakeLen > len(data)-9 || handshakeLen > recordLen-4 {
		return nil, fmt.Errorf("fragmented or truncated ClientHello")
	}
	r := reader{data[9 : 9+handshakeLen]}
	legacy, err := r.take(2)
	if err != nil {
		return nil, err
	}
	h := &hello{LegacyVersion: fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(legacy))}
	if _, err = r.take(32); err != nil {
		return nil, err
	}
	if _, err = r.vector(1); err != nil {
		return nil, err
	}
	suites, err := r.vector(2)
	if err != nil {
		return nil, err
	}
	if h.CipherSuites, err = words(suites); err != nil {
		return nil, err
	}
	if _, err = r.vector(1); err != nil {
		return nil, err
	}
	if len(r.data) == 0 {
		return h, nil
	}
	exts, err := r.vector(2)
	if err != nil {
		return nil, err
	}
	e := reader{exts}
	for len(e.data) > 0 {
		kind, err := e.take(2)
		if err != nil {
			return nil, err
		}
		value, err := e.vector(2)
		if err != nil {
			return nil, err
		}
		id := binary.BigEndian.Uint16(kind)
		v := reader{value}
		switch id {
		case 10, 13, 43:
			width := 2
			if id == 43 {
				width = 1
			}
			list, err := v.vector(width)
			if err != nil {
				return nil, err
			}
			decoded, err := words(list)
			if err != nil {
				return nil, err
			}
			switch id {
			case 10:
				h.Groups = decoded
			case 13:
				h.Signatures = decoded
			case 43:
				h.Supported = decoded
			}
		case 51:
			list, err := v.vector(2)
			if err != nil {
				return nil, err
			}
			shares := reader{list}
			h.InitialKeyShare = []string{}
			for len(shares.data) > 0 {
				group, err := shares.take(2)
				if err != nil {
					return nil, err
				}
				if _, err = shares.vector(2); err != nil {
					return nil, err
				}
				h.InitialKeyShare = append(h.InitialKeyShare, fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(group)))
			}
		}
	}
	return h, nil
}

func option(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func memoryArgs(c testCase) []string {
	disabled := "-"
	if c.Disable12 {
		disabled = "disable12"
	}
	return []string{c.Min, c.Max, disabled, option(c.Cipher), option(c.Ciphersuites), option(c.Groups), option(c.Sigalgs)}
}

func cliArgs(c testCase) []string {
	args := []string{"-min_protocol", c.Min, "-max_protocol", c.Max}
	if c.Disable12 {
		args = append(args, "-no_tls1_2")
	}
	for _, item := range [][2]string{{"-cipher", c.Cipher}, {"-ciphersuites", c.Ciphersuites}, {"-groups", c.Groups}, {"-sigalgs", c.Sigalgs}} {
		if item[1] != "" {
			args = append(args, item[0], item[1])
		}
	}
	return args
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if exit, ok := err.(*exec.ExitError); ok {
		return exit.ExitCode()
	}
	return -1
}

func capture(c testCase) ([]string, []byte, int, string) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, nil, -1, err.Error()
	}
	defer listener.Close()
	args := append([]string{"s_client", "-connect", listener.Addr().String()}, cliArgs(c)...)
	cmd := exec.Command("openssl", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return append([]string{"openssl"}, args...), nil, -1, err.Error()
	}
	_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
	conn, err := listener.Accept()
	var received []byte
	if err == nil {
		_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		header := make([]byte, 5)
		if _, err = io.ReadFull(conn, header); err == nil {
			body := make([]byte, int(binary.BigEndian.Uint16(header[3:])))
			if n, _ := io.ReadFull(conn, body); n > 0 {
				received = append(header, body[:n]...)
			}
		}
		conn.Close()
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		waitErr = <-done
	}
	return append([]string{"openssl"}, args...), received, exitCode(waitErr), strings.TrimSpace(stderr.String())
}

func commandOutput(args ...string) string {
	data, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("%s (error: %v)", strings.TrimSpace(string(data)), err)
	}
	return strings.TrimSpace(string(data))
}

func checkSet(name string, actual, expected []string) string {
	actualSet, expectedSet := map[string]bool{}, map[string]bool{}
	for _, v := range actual {
		if name != "cipher suites" || v != "0x00ff" {
			actualSet[v] = true
		}
	}
	for _, v := range expected {
		expectedSet[v] = true
	}
	return fmt.Sprintf("%s: requested %v, observed %v, exact set match=%t", name, expected, actual, reflect.DeepEqual(actualSet, expectedSet))
}

func requestChecks(r result) []string {
	h := r.Memory
	if h == nil {
		return []string{"No ClientHello was produced; inspect the local failure and any captured alert."}
	}
	switch r.Case.ID {
	case "tls12":
		return []string{
			checkSet("cipher suites", h.CipherSuites, []string{"0xc02f"}),
			"TLS 1.2 legacy ClientHello version alone does not establish an exact minimum version.",
		}
	case "tls13":
		return []string{
			checkSet("versions", h.Supported, []string{"0x0304"}),
			checkSet("cipher suites", h.CipherSuites, []string{"0x1301", "0x1302"}),
			checkSet("groups", h.Groups, []string{"0x0017", "0x0018"}),
			checkSet("signature schemes", h.Signatures, []string{"0x0804", "0x0403"}),
			"Initial key shares are listed separately from the supported group set.",
		}
	case "unknown":
		return []string{fmt.Sprintf("Unknown cipher was included in the requested list; setter accepted the list=%t; only %v appeared as cipher-suite codes.", strings.Contains(r.Setters, "cipher_list=1"), h.CipherSuites)}
	case "noncontiguous":
		return []string{checkSet("versions", h.Supported, []string{"0x0304", "0x0302"})}
	default:
		return nil
	}
}

func main() {
	dir := os.Getenv("PROTOTYPE_DIR")
	if dir == "" {
		dir = ".tmp/issue-91-exact-offer"
	}
	client := filepath.Join(dir, "client")
	if out, err := exec.Command("cc", "-Wall", "-Wextra", "-o", client, filepath.Join(dir, "client.c"), "-lssl", "-lcrypto").CombinedOutput(); err != nil {
		fmt.Fprintln(os.Stderr, string(out), err)
		os.Exit(1)
	}
	results := make([]result, 0, len(cases))
	for _, c := range cases {
		cmd := exec.Command(client, memoryArgs(c)...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		row := result{Case: c, Setters: strings.TrimSpace(stderr.String()), MemoryExit: exitCode(err), MemoryRecord: hex.EncodeToString(stdout.Bytes())}
		if stdout.Len() > 0 {
			row.Memory, err = parse(stdout.Bytes())
			if err != nil {
				row.MemoryError = err.Error()
			}
		}
		var wire []byte
		row.WireCommand, wire, row.WireExit, row.WireError = capture(c)
		row.WireRecord = hex.EncodeToString(wire)
		if len(wire) > 0 {
			row.Wire, err = parse(wire)
			if err != nil {
				row.WireParseError = err.Error()
			}
		}
		if row.Memory != nil && row.Wire != nil {
			match := reflect.DeepEqual(row.Memory, row.Wire)
			row.Match = &match
		}
		row.Checks = requestChecks(row)
		match := "not comparable"
		if row.Match != nil {
			match = fmt.Sprint(*row.Match)
		}
		fmt.Printf("%s: memory_exit=%d wire_bytes=%d parsed_fields_match=%s\n", c.ID, row.MemoryExit, len(wire), match)
		results = append(results, row)
	}
	env := map[string]string{}
	for _, name := range []string{"OPENSSL_CONF", "OPENSSL_MODULES"} {
		env[name] = "unset"
		if os.Getenv(name) != "" {
			env[name] = "set"
		}
	}
	report := map[string]any{
		"revision":   commandOutput("git", "rev-parse", "HEAD"),
		"platform":   commandOutput("uname", "-sm"),
		"runtime":    commandOutput("openssl", "version", "-a"),
		"providers":  commandOutput("openssl", "list", "-providers"),
		"headers":    commandOutput("pkg-config", "--modversion", "openssl"),
		"libraries":  commandOutput("ldd", client),
		"config_env": env,
		"limitations": []string{
			"Local ClientHello generation only; no completed TLS handshake, certificate verification, HTTP, or application backend.",
			"The memory-BIO client uses libssl directly; the loopback client is the OpenSSL command-line tool, not the application.",
			"Parsed fields are compared independently; random bytes, extensions outside this probe, server behavior, and end-to-end offer verification are not compared.",
			"Separate generated ClientHellos do not prove that the application will send the same bytes it previously inspected.",
			"This diagnostic probe intentionally makes loopback connections for mismatches; it does not implement a fail-closed production gate.",
			"Legacy ClientHello version is not a complete supported-version list when the supported_versions extension is absent.",
			"TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00ff) is a signaling value, not a negotiable cipher suite.",
			"Security level 4 is an experiment-local setting, not a claim about configured host policy.",
		},
		"results": results,
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "results.json"), append(data, '\n'), 0644); err != nil {
		panic(err)
	}
	template, err := os.ReadFile(filepath.Join(dir, "report-template.html"))
	if err != nil {
		panic(err)
	}
	html := bytes.Replace(template, []byte("/*RESULTS*/"), bytes.ReplaceAll(data, []byte("</"), []byte("<\\/")), 1)
	if err := os.WriteFile(filepath.Join(dir, "report.html"), html, 0644); err != nil {
		panic(err)
	}
	fmt.Println("Evidence:", filepath.Join(dir, "results.json"))
	fmt.Println("Interactive report:", filepath.Join(dir, "report.html"))
}
