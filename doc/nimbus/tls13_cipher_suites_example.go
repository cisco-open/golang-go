// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"net"
	"time"
)

func main() {
	// Generate a test certificate for all examples
	cert, err := generateTestCertificate()
	if err != nil {
		log.Fatalf("Failed to generate test certificate: %v", err)
	}

	// Example 1: Default TLS 1.3 behavior (Go will choose optimal cipher suites)
	fmt.Println("=== Example 1: Default TLS 1.3 cipher suite behavior ===")
	if err := runTLSExample("Default configuration (Go's hardware-optimized selection)",
		&tls.Config{
			Certificates: []tls.Certificate{cert},
		},
		&tls.Config{
			InsecureSkipVerify: true,
		}); err != nil {
		log.Fatalf("Example 1 failed: %v", err)
	}

	// Example 2: Explicit TLS 1.3 cipher suite configuration
	fmt.Println("\n=== Example 2: Explicit TLS 1.3 cipher suite configuration ===")
	if err := runTLSExample("Server configured with AES-128-GCM only",
		&tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			CipherSuitesTLS13: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
			},
		},
		&tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
		}); err != nil {
		log.Fatalf("Example 2a failed: %v", err)
	}

	if err := runTLSExample("Client configured with AES-256-GCM only",
		&tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
		},
		&tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			CipherSuitesTLS13: []uint16{
				tls.TLS_AES_256_GCM_SHA384,
			},
		}); err != nil {
		log.Fatalf("Example 2b failed: %v", err)
	}

	if err := runTLSExample("Both sides configured with ChaCha20-Poly1305",
		&tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS13,
			MaxVersion:   tls.VersionTLS13,
			CipherSuitesTLS13: []uint16{
				tls.TLS_CHACHA20_POLY1305_SHA256,
			},
		},
		&tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			MaxVersion:         tls.VersionTLS13,
			CipherSuitesTLS13: []uint16{
				tls.TLS_CHACHA20_POLY1305_SHA256,
			},
		}); err != nil {
		if !fips140.Enabled() {
			log.Fatalf("Example 2c failed: %v", err)
		} else {
			fmt.Println("Example 2c rejected ChaCha20-Poly1305 cipher suite in FIPS mode, as expected.")
		}
	}
	fmt.Println("\n=== All TLS 1.3 cipher suite examples completed successfully! ===")
	fmt.Println("\nNote: TLS 1.3 cipher suite selection is automatic in Go.")
}

// runTLSExample performs a TLS handshake with the given server and client configurations
func runTLSExample(description string, serverConfig, clientConfig *tls.Config) error {
	fmt.Printf("Testing: %s\n", description)

	// Print configuration details
	fmt.Printf("Server TLS version range: 0x%04X - 0x%04X\n",
		getMinVersion(serverConfig), getMaxVersion(serverConfig))
	fmt.Printf("Client TLS version range: 0x%04X - 0x%04X\n",
		getMinVersion(clientConfig), getMaxVersion(clientConfig))

	// Create connected pair of network connections
	serverConn, clientConn := createConnectedPair()
	defer serverConn.Close()
	defer clientConn.Close()

	// Channel to receive server handshake result
	serverDone := make(chan error, 1)
	var serverTLSConn *tls.Conn

	// Start server handshake in goroutine
	go func() {
		var err error
		serverTLSConn = tls.Server(serverConn, serverConfig)
		err = serverTLSConn.Handshake()
		serverDone <- err
	}()

	// Start client handshake
	clientTLSConn := tls.Client(clientConn, clientConfig)
	clientErr := clientTLSConn.Handshake()

	// Wait for server to complete
	serverErr := <-serverDone

	if clientErr != nil {
		fmt.Printf("❌ Client handshake failed: %v\n", clientErr)
		return fmt.Errorf("client handshake failed: %w", clientErr)
	}
	if serverErr != nil {
		fmt.Printf("❌ Server handshake failed: %v\n", serverErr)
		return fmt.Errorf("server handshake failed: %w", serverErr)
	}

	// Get connection state and display negotiated cipher suite
	clientState := clientTLSConn.ConnectionState()
	serverState := serverTLSConn.ConnectionState()

	fmt.Printf("✅ Handshake successful!\n")
	fmt.Printf("   Negotiated TLS version: 0x%04X (%s)\n",
		clientState.Version, getTLSVersionName(clientState.Version))
	fmt.Printf("   Negotiated cipher suite: 0x%04X (%s)\n",
		clientState.CipherSuite, tls.CipherSuiteTLS13Name(clientState.CipherSuite))
	fmt.Printf("   Server name: %s\n", clientState.ServerName)
	fmt.Printf("   Client/Server cipher match: %t\n",
		clientState.CipherSuite == serverState.CipherSuite)

	// Test data exchange
	testMessage := "Hello, TLS 1.3!"
	go func() {
		clientTLSConn.Write([]byte(testMessage))
		clientTLSConn.Close()
	}()

	buffer := make([]byte, len(testMessage))
	_, err := serverTLSConn.Read(buffer)
	if err != nil {
		fmt.Printf("⚠️  Data exchange failed: %v\n", err)
		return fmt.Errorf("data exchange failed: %w", err)
	} else {
		fmt.Printf("✅ Data exchange successful: '%s'\n", string(buffer))
	}

	serverTLSConn.Close()
	fmt.Println()
	return nil
}

// Helper functions
func getMinVersion(config *tls.Config) uint16 {
	if config.MinVersion != 0 {
		return config.MinVersion
	}
	return tls.VersionTLS12 // Go's default minimum
}

func getMaxVersion(config *tls.Config) uint16 {
	if config.MaxVersion != 0 {
		return config.MaxVersion
	}
	return tls.VersionTLS13 // Go's default maximum
}

func getTLSVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "Unknown"
	}
}

// generateTestCertificate creates a self-signed certificate for testing
func generateTestCertificate() (tls.Certificate, error) {
	// Generate private key
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}

	// Create certificate template
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization:  []string{"TLS 1.3 Example"},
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
		return tls.Certificate{}, err
	}

	return tls.Certificate{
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
