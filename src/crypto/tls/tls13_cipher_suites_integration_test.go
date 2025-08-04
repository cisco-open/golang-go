// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/internal/boring"
	"crypto/rand"
	"crypto/tls/internal/fips140tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// TestTLS13CipherSuiteConfigurationIntegration tests the end-to-end behavior
// of TLS 1.3 cipher suite configuration in actual handshakes
func TestTLS13CipherSuiteConfigurationIntegration(t *testing.T) {
	// Generate a test certificate
	cert, err := generateTestCertificate()
	if err != nil {
		t.Fatalf("Failed to generate test certificate: %v", err)
	}

	tests := []struct {
		name          string
		serverConfig  *Config
		clientConfig  *Config
		expectedSuite uint16
		shouldSucceed bool
	}{
		{
			name: "default configuration",
			serverConfig: &Config{
				Certificates: []Certificate{cert},
			},
			clientConfig: &Config{
				InsecureSkipVerify: true,
			},
			expectedSuite: TLS_AES_128_GCM_SHA256, // Default first choice with hardware
			shouldSucceed: true,
		},
		{
			name: "server only supports AES-128",
			serverConfig: &Config{
				Certificates: []Certificate{cert},
				CipherSuitesTLS13: []uint16{
					TLS_AES_128_GCM_SHA256,
				},
			},
			clientConfig: &Config{
				InsecureSkipVerify: true,
			},
			expectedSuite: TLS_AES_128_GCM_SHA256,
			shouldSucceed: true,
		},
		{
			name: "client only supports AES-128",
			serverConfig: &Config{
				Certificates: []Certificate{cert},
			},
			clientConfig: &Config{
				InsecureSkipVerify: true,
				CipherSuitesTLS13: []uint16{
					TLS_AES_128_GCM_SHA256,
				},
			},
			expectedSuite: TLS_AES_128_GCM_SHA256,
			shouldSucceed: true,
		},
		{
			name: "no mutual cipher suites",
			serverConfig: &Config{
				Certificates: []Certificate{cert},
				CipherSuitesTLS13: []uint16{
					TLS_AES_128_GCM_SHA256,
				},
			},
			clientConfig: &Config{
				InsecureSkipVerify: true,
				CipherSuitesTLS13: []uint16{
					TLS_AES_256_GCM_SHA384, // Only this one
				},
			},
			shouldSucceed: false, // No overlap
		},
	}
	if !hasAESGCMHardwareSupport {
		tests[0].expectedSuite = TLS_CHACHA20_POLY1305_SHA256 // Fallback to ChaCha20 if no AES-GCM hardware support
	}
	if fips140tls.Required() || boring.Enabled {
		tests[0].expectedSuite = TLS_AES_128_GCM_SHA256 // FIPS mode uses only AES-GCM
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create server
			serverConn, clientConn := createConnectedPair()

			// Configure TLS 1.3 only
			tt.serverConfig.MinVersion = VersionTLS13
			tt.serverConfig.MaxVersion = VersionTLS13
			tt.clientConfig.MinVersion = VersionTLS13
			tt.clientConfig.MaxVersion = VersionTLS13

			// Start server handshake in goroutine
			serverDone := make(chan error, 1)
			var serverTLSConn *Conn
			go func() {
				var err error
				serverTLSConn = Server(serverConn, tt.serverConfig)
				err = serverTLSConn.Handshake()
				serverDone <- err
			}()

			// Start client handshake
			clientTLSConn := Client(clientConn, tt.clientConfig)
			clientErr := clientTLSConn.Handshake()

			// Wait for server to complete
			serverErr := <-serverDone

			if tt.shouldSucceed {
				if clientErr != nil {
					t.Errorf("%d: Client handshake failed: %v", i, clientErr)
					return
				}
				if serverErr != nil {
					t.Errorf("%d: Server handshake failed: %v", i, serverErr)
					return
				}

				// Check that the expected cipher suite was negotiated
				clientState := clientTLSConn.ConnectionState()
				if clientState.CipherSuite != tt.expectedSuite {
					t.Errorf("%d: Expected cipher suite 0x%04X (%s), got 0x%04X (%s)",
						i, tt.expectedSuite, CipherSuiteTLS13Name(tt.expectedSuite),
						clientState.CipherSuite, CipherSuiteTLS13Name(clientState.CipherSuite))
				}

				// Verify TLS 1.3 was used
				if clientState.Version != VersionTLS13 {
					t.Errorf("%d: Expected TLS 1.3, got version 0x%04X", i, clientState.Version)
				}

				// Clean up connections
				clientTLSConn.Close()
				serverTLSConn.Close()
			} else {
				// Expect handshake to fail
				if clientErr == nil && serverErr == nil {
					t.Errorf("%d: Expected handshake to fail, but it succeeded", i)
					clientTLSConn.Close()
					serverTLSConn.Close()
				}
			}

			serverConn.Close()
			clientConn.Close()
		})
	}
}

// generateTestCertificate creates a self-signed certificate for testing
func generateTestCertificate() (Certificate, error) {
	// Generate private key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Certificate{}, err
	}

	// Create certificate template
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization:  []string{"Test"},
			Country:       []string{"US"},
			Province:      []string{""},
			Locality:      []string{"Test City"},
			StreetAddress: []string{""},
			PostalCode:    []string{""},
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:    x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:    []string{"localhost"},
	}

	// Create certificate
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return Certificate{}, err
	}

	return Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  privateKey,
	}, nil
}

// createConnectedPair creates a pair of connected net.Conn for testing
func createConnectedPair() (net.Conn, net.Conn) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer listener.Close()

	// Channel to pass the server connection
	serverConnChan := make(chan net.Conn, 1)

	// Accept connection in goroutine
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			panic(err)
		}
		serverConnChan <- conn
	}()

	// Connect as client
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		panic(err)
	}

	// Get server connection
	serverConn := <-serverConnChan

	return serverConn, clientConn
}
