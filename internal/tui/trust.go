package tui

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/reinaldoborges/tls-test/internal/operation"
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

func runTest(service Service, rawURL string, mode trustMode, caPath string, options operation.Offer) tea.Cmd {
	snapshot := inputSnapshot{url: rawURL, offer: options, trust: mode, caPath: caPath}
	return runTestWithCAPEM(service, snapshot, nil)
}

func runTestWithCAPEM(service Service, snapshot inputSnapshot, caPEM []byte) tea.Cmd {
	return func() tea.Msg {
		return resultMsg(runHTTPSWithCAPEM(context.Background(), service, snapshot, caPEM))
	}
}

func runHTTPSWithCAPEM(ctx context.Context, service Service, snapshot inputSnapshot, caPEM []byte) operation.HTTPSResult {
	request, err := snapshot.httpsRequest()
	if err != nil {
		return operation.HTTPSResult{Failure: &operation.Failure{Stage: operation.FailureInput, Message: err.Error()}}
	}
	if request.Trust == operation.TrustSystemAndCustom || request.Trust == operation.TrustCustomOnly {
		if snapshot.hasEmbeddedCA {
			request.AdditionalCAPEM = append([]byte(nil), caPEM...)
		} else {
			certificates, err := readCAFile(snapshot.caPath)
			if err != nil {
				return operation.HTTPSResult{
					TLS:                     operation.TLSHandshake{Status: operation.StatusNotAttempted},
					CertificateVerification: operation.Verification{Status: operation.StatusFailed},
					HTTP:                    operation.HTTPResponse{Status: operation.StatusNotAttempted},
					Failure:                 &operation.Failure{Stage: operation.FailureVerification, Message: err.Error()},
				}
			}
			request.AdditionalCAPEM = certificates
		}
	}
	if err := operation.ValidateHTTPSRequest(request); err != nil {
		return operation.HTTPSResult{Failure: &operation.Failure{Stage: operation.FailureInput, Message: err.Error()}}
	}
	return service.Run(ctx, request)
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
