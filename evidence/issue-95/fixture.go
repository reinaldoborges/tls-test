// This disposable loopback fixture supports the issue-95 TUI evidence only.
package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
)

type listener struct {
	net.Listener
	connections atomic.Int64
}

func (l *listener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		log.Printf("target_connection=%d", l.connections.Add(1))
	}
	return conn, err
}

func main() {
	cert, err := tls.LoadX509KeyPair(os.Args[1], os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	defer raw.Close()
	l := &listener{Listener: raw}
	config := &tls.Config{Certificates: []tls.Certificate{cert}}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("http_request=%s %s", r.Method, r.URL.Path)
		fmt.Fprintln(w, "issue-95 local fixture")
	})}
	log.Printf("ready https://%s/", raw.Addr())
	log.Fatal(server.Serve(tls.NewListener(l, config)))
}
