package tui

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/httpscheck"
)

type trustMode int

const (
	trustSystem trustMode = iota
	trustSystemAndCustom
	trustCustomOnly
	trustUnverified
	trustModeCount
)

func (m trustMode) String() string {
	switch m {
	case trustSystem:
		return "system roots (verified)"
	case trustSystemAndCustom:
		return "system + custom CA"
	case trustCustomOnly:
		return "custom CA only"
	case trustUnverified:
		return "unverified"
	default:
		return "invalid"
	}
}

func (m trustMode) usesCA() bool {
	return m == trustSystemAndCustom || m == trustCustomOnly
}

func runTest(service Service, rawURL string, mode trustMode, caPath string, options httpscheck.TLSOptions) tea.Cmd {
	return runTestWithCAPEM(service, rawURL, mode, caPath, nil, false, options)
}

func runTestWithCAPEM(service Service, rawURL string, mode trustMode, caPath string, caPEM []byte, hasCAPEM bool, options httpscheck.TLSOptions) tea.Cmd {
	return func() tea.Msg {
		config := httpscheck.Config{URL: rawURL, TLS: options, TrustOnlyCustomRoots: mode == trustCustomOnly, SkipVerification: mode == trustUnverified}
		if mode.usesCA() {
			if hasCAPEM {
				config.AdditionalCAPEM = append([]byte(nil), caPEM...)
			} else {
				certificates, err := readCAFile(caPath)
				if err != nil {
					return resultMsg(httpscheck.Result{
						TLS:          httpscheck.TLSResult{Status: httpscheck.StatusNotAttempted},
						Verification: httpscheck.VerificationResult{Status: httpscheck.StatusFailed},
						HTTP:         httpscheck.HTTPResult{Status: httpscheck.StatusNotAttempted},
						Failure:      &httpscheck.Failure{Stage: httpscheck.StageVerification, Message: err.Error()},
					})
				}
				config.AdditionalCAPEM = certificates
			}
		}
		return resultMsg(service.Run(context.Background(), config))
	}
}

func readCAFile(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("CA file path is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("could not open CA file: %w", err)
	}
	defer file.Close()
	const maxCABytes = 1024 * 1024
	data, err := io.ReadAll(io.LimitReader(file, maxCABytes+1))
	if err != nil {
		return nil, fmt.Errorf("could not read CA file: %w", err)
	}
	if len(data) == 0 || len(data) > maxCABytes {
		return nil, fmt.Errorf("CA file must contain between 1 and %d bytes", maxCABytes)
	}
	return data, nil
}
