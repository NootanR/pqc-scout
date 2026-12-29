package main

import (
	"crypto/tls"
	"flag"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
)

func main() {
	listen := flag.String("listen", ":8443", "Address to terminate hybrid PQ-TLS on")
	backend := flag.String("backend", "http://127.0.0.1:8080", "Legacy HTTP backend URL")
	certFile := flag.String("cert", "cert.pem", "TLS certificate path")
	keyFile := flag.String("key", "key.pem", "TLS private key path")
	flag.Parse()

	targetURL, err := url.Parse(*backend)
	if err != nil {
		log.Fatalf("invalid backend URL: %v", err)
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)

	// Enforce TLS 1.3 and prefer hybrid post-quantum X25519MLKEM768 first.
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.X25519, // graceful fallback for older clients
		},
	}

	server := &http.Server{
		Addr:      *listen,
		Handler:   proxy,
		TLSConfig: tlsCfg,
	}

	log.Printf("pqc-proxy listening on %s -> %s (preferring X25519MLKEM768)", *listen, targetURL)
	if err := server.ListenAndServeTLS(*certFile, *keyFile); err != nil {
		log.Fatalf("server failed: %v", err)
	}
}
