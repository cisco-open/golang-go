// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package tls

import (
	"crypto/internal/boring"
	"crypto/tls/internal/fips140tls"
	"slices"
	"testing"
)

func TestConfigCipherSuitesTLS13(t *testing.T) {
	tests := []struct {
		name            string
		config          *Config
		aesGCMPreferred bool
		want            []uint16
	}{
		{
			name:            "nil config uses default AES-GCM preferred",
			config:          &Config{},
			aesGCMPreferred: true,
			want:            defaultCipherSuitesTLS13,
		},
		{
			name:            "nil config uses default ChaCha20 preferred",
			config:          &Config{},
			aesGCMPreferred: false,
			want:            defaultCipherSuitesTLS13NoAES,
		},
		{
			name: "Show that the order of cipher suites is ignored",
			config: &Config{
				CipherSuitesTLS13: []uint16{
					TLS_CHACHA20_POLY1305_SHA256,
					TLS_AES_256_GCM_SHA384,
					TLS_AES_128_GCM_SHA256,
				},
			},
			aesGCMPreferred: false, // Should be ignored when custom order is specified
			want: []uint16{
				TLS_CHACHA20_POLY1305_SHA256,
				TLS_AES_128_GCM_SHA256,
				TLS_AES_256_GCM_SHA384,
			},
		},
		{
			name: "invalid cipher suites filtered out",
			config: &Config{
				CipherSuitesTLS13: []uint16{
					TLS_AES_128_GCM_SHA256,
					0x9999, // Invalid cipher suite
					TLS_AES_256_GCM_SHA384,
				},
			},
			want: []uint16{
				TLS_AES_128_GCM_SHA256,
				TLS_AES_256_GCM_SHA384,
			},
		},
	}

	if fips140tls.Required() || boring.Enabled {
		tests[0].want = allowedCipherSuitesTLS13FIPS
		tests[1].want = allowedCipherSuitesTLS13FIPS
		tests[2].want = []uint16{
			TLS_AES_128_GCM_SHA256,
			TLS_AES_256_GCM_SHA384,
		}
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.config.cipherSuitesTLS13(tt.aesGCMPreferred)
			if !slices.Equal(got, tt.want) {
				t.Errorf("%d: want %v got %v", i, got, tt.want)
			}
		})
	}
}

func TestCipherSuiteTLS13Name(t *testing.T) {
	tests := []struct {
		id   uint16
		want string
	}{
		{TLS_AES_128_GCM_SHA256, "TLS_AES_128_GCM_SHA256"},
		{TLS_AES_256_GCM_SHA384, "TLS_AES_256_GCM_SHA384"},
		{TLS_CHACHA20_POLY1305_SHA256, "TLS_CHACHA20_POLY1305_SHA256"},
		{0x9999, "0x9999"}, // Invalid cipher suite
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			got := CipherSuiteTLS13Name(tt.id)
			if got != tt.want {
				t.Errorf("CipherSuiteTLS13Name(%#x) = %v, want %v", tt.id, got, tt.want)
			}
		})
	}
}
