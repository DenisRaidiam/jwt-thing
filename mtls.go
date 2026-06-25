package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"os"
)

// loadTLSTransport builds an HTTP transport that presents the given client
// certificate and key for mutual TLS. The same key is also used to sign the
// private_key_jwt client assertion elsewhere.
func loadTLSTransport(certPath, keyPath string) (*http.Transport, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load mTLS key pair: %w", err)
	}
	return &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			// INSECURE: server certificate verification is disabled for the
			// Raidiam CI test environment. Do not use against production.
			InsecureSkipVerify: true,
		},
	}, nil
}

// insecureTransport is the base transport for non-mTLS calls. It skips server
// certificate verification (test environment only).
func insecureTransport() *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// INSECURE: see loadTLSTransport.
			InsecureSkipVerify: true,
		},
	}
}

// clientIDFromCert reads the client certificate's subject CommonName (a bare
// UUID). Note: OpenID Federation deployments (e.g. Raidiam's bank AS) expect the
// full RP entity identifier URL as client_id, of which this CN is only the last
// path segment — pass the full URL via -client-id in that case.
func clientIDFromCert(certPath string) (string, error) {
	data, err := os.ReadFile(certPath)
	if err != nil {
		return "", err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return "", fmt.Errorf("no PEM block found in %s", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("parse certificate %s: %w", certPath, err)
	}
	if cert.Subject.CommonName == "" {
		return "", fmt.Errorf("certificate %s has no subject CommonName to use as client_id", certPath)
	}
	return cert.Subject.CommonName, nil
}
