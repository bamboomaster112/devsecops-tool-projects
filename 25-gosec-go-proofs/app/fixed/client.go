package docs

import (
	"crypto/tls"
	"math/rand"
	"net/http"
	"time"
)

// NewCRMClient talks to the CRM with normal certificate checks and TLS 1.2 or newer.
func NewCRMClient() *http.Client {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
	}
}

// Backoff adds random jitter to retries so clients do not retry in lockstep.
func Backoff(attempt int) time.Duration {
	jitter := time.Duration(rand.Intn(250)) * time.Millisecond // #nosec G404 -- jitter, not a secret
	return time.Duration(attempt)*time.Second + jitter
}

// Serve starts the docs server with timeouts, so slow clients cannot hold connections open.
func Serve(mux *http.ServeMux) error {
	srv := &http.Server{Addr: "127.0.0.1:8080", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}
