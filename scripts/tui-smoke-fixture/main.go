package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatal("usage: tui-smoke-fixture cert.pem key.pem")
	}

	certificate, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:18443")
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()

	config := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			time.Sleep(3 * time.Second)
			return nil, nil
		},
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-Fixture", "loopback-only")
			_, _ = fmt.Fprintln(w, "controlled local TLS fixture")
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}

	log.Println("local TUI fixture listening on https://127.0.0.1:18443")
	if err := server.Serve(tls.NewListener(listener, config)); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
