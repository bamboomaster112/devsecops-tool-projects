package docs

import (
	"crypto/tls"
	"math/rand"
	"net/http"
	"time"
)

// NewCRMClient talks to the CRM. Someone turned off certificate checks while testing.
func NewCRMClient() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

// Backoff adds random jitter to retries so clients do not retry in lockstep.
func Backoff(attempt int) time.Duration {
	jitter := time.Duration(rand.Intn(250)) * time.Millisecond // #nosec G404 -- jitter, not a secret
	return time.Duration(attempt)*time.Second + jitter
}

// Serve starts the docs server.
func Serve(mux *http.ServeMux) error {
	return http.ListenAndServe("127.0.0.1:8080", mux)
}
