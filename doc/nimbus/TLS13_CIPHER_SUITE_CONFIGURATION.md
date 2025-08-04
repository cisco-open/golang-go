# TLS 1.3 Cipher Suite Configuration

This document describes the new TLS 1.3 cipher suite configuration capability added to the Go FIPS TLS implementation.

## Overview

Prior to this implementation, TLS 1.3 cipher suites were not user-configurable.
This enhancement adds the ability to configure TLS 1.3 cipher suites while
maintaining FIPS compliance and backwards compatibility. The priority of the
cipher suites is not configurable and is determined automatically based on
hardware capabilities.

## New Features

### 1. CipherSuitesTLS13 Configuration Field

A new field `CipherSuitesTLS13 []uint16` has been added to the `tls.Config` struct:

```go
type Config struct {
    // ... existing fields ...

    // CipherSuitesTLS13 is a list of enabled TLS 1.3 cipher suites. The order
    // is not configurable and is determined automatically based on hardware
    // capabilities.
    //
    // If CipherSuitesTLS13 is nil, a safe default list is used with automatic
    // Hardware-based automatic ordering (AES-GCM on hardware with AES
    // acceleration, ChaCha20-Poly1305 otherwise).
    //
    // In FIPS 140-3 mode, only FIPS-approved cipher suites are available
    // regardless of this configuration.
    CipherSuitesTLS13 []uint16

    // ... other fields ...
}
```

### 2. CipherSuiteTLS13Name Function

A new helper function to get human-readable names for TLS 1.3 cipher suites:

```go
// CipherSuiteTLS13Name returns the name of the TLS 1.3 cipher suite with the given ID,
// or a fallback representation of the ID value if the cipher suite is not implemented
// by this package.
func CipherSuiteTLS13Name(id uint16) string
```

## Supported TLS 1.3 Cipher Suites

The following TLS 1.3 cipher suites are supported:

| Cipher Suite ID | Name | FIPS Approved |
|-----------------|------|---------------|
| 0x1301 | TLS_AES_128_GCM_SHA256 | ✅ Yes |
| 0x1302 | TLS_AES_256_GCM_SHA384 | ✅ Yes |
| 0x1303 | TLS_CHACHA20_POLY1305_SHA256 | ❌ No |

## Configuration Behavior

### Default Behavior (CipherSuitesTLS13 = nil)

When `CipherSuitesTLS13` is `nil`, the implementation uses automatic hardware-based ordering:

- **With AES hardware acceleration**: `[TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256]`
- **Without AES hardware acceleration**: `[TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384]`

### Custom Cipher Suites

When `CipherSuitesTLS13` is set, the specified cipher suites are used and
hardware-based ordering is used to determine the order. The order of
this configuration list is ignored:

```go
config := &tls.Config{
    CipherSuitesTLS13: []uint16{
        tls.TLS_CHACHA20_POLY1305_SHA256,
        tls.TLS_AES_256_GCM_SHA384,
        tls.TLS_AES_128_GCM_SHA256,
    },
}
```

### FIPS Mode Filtering

In FIPS 140-3 mode (when `fips140tls.Required()` or `boring.Enabled()` returns true), only FIPS-approved cipher suites are available regardless of configuration:

```go
// In FIPS mode, this configuration:
config := &tls.Config{
    CipherSuitesTLS13: []uint16{
        tls.TLS_CHACHA20_POLY1305_SHA256, // NOT FIPS approved - filtered out
        tls.TLS_AES_256_GCM_SHA384,       // FIPS approved - kept
        tls.TLS_AES_128_GCM_SHA256,       // FIPS approved - kept
    },
}

// Results in hardware-based order: [TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384]
```

## Usage Examples

### Basic Configuration

```go
// Default behavior
config := &tls.Config{
    // CipherSuitesTLS13 is nil - uses hardware-optimized defaults
}

// Don't use ChaCha20-Poly1305
config := &tls.Config{
    CipherSuitesTLS13: []uint16{
        tls.TLS_AES_256_GCM_SHA384,
        tls.TLS_AES_128_GCM_SHA256,
    },
}
```

### HTTP Server Configuration

```go
server := &http.Server{
    Addr: ":8443",
    TLSConfig: &tls.Config{
        CipherSuitesTLS13: []uint16{
            tls.TLS_AES_256_GCM_SHA384, // Enable only AES-256-GCM
        },
    },
}
```

### HTTP Client Configuration

```go
client := &http.Client{
    Transport: &http.Transport{
        TLSClientConfig: &tls.Config{
            CipherSuitesTLS13: []uint16{
                tls.TLS_AES_128_GCM_SHA256, // Enable only AES-128-GCM
            },
        },
    },
}
```

## FIPS Compliance

This implementation maintains full FIPS 140-3 compliance:

1. **Automatic Filtering**: Non-FIPS cipher suites are automatically filtered out in FIPS mode
2. **Validation**: The `validateCipherSuitesTLS13FIPS()` function can validate configurations
3. **Approved Algorithms**: Only AES-GCM cipher suites are approved in FIPS mode

## Backwards Compatibility

- **Existing Code**: Applications using the default behavior (CipherSuitesTLS13 = nil) continue to work unchanged
- **Hardware Optimization**: Automatic AES-GCM vs ChaCha20 preference is preserved as the default
- **API Consistency**: Follows the same patterns as the existing `CipherSuites` field for TLS 1.2

## Error Handling

- **Invalid Cipher Suites**: Unsupported cipher suite IDs are silently filtered out rather than causing errors
- **Empty Lists**: If all cipher suites are filtered out, the handshake will fail with an appropriate error
- **FIPS Violations**: In FIPS mode, non-approved cipher suites are automatically removed

## Testing

The implementation includes comprehensive tests covering:

- Default behavior validation
- Custom cipher suite configurations
- FIPS mode filtering
- Configuration cloning
- Error handling scenarios

## Migration Guide

### From Default TLS 1.3 Behavior

No changes required - existing code continues to work with automatic hardware-based optimization.

### Adding Custom Configuration

```go
// Before: No configuration possible
config := &tls.Config{}

// After: Custom cipher suite selection
config := &tls.Config{
    CipherSuitesTLS13: []uint16{
        tls.TLS_AES_256_GCM_SHA384,
        tls.TLS_AES_128_GCM_SHA256,
    },
}
```

### FIPS Environment

```go
// Configuration is automatically filtered in FIPS mode
config := &tls.Config{
    CipherSuitesTLS13: []uint16{
        tls.TLS_AES_128_GCM_SHA256,
        tls.TLS_AES_256_GCM_SHA384,
        // ChaCha20 suites automatically filtered out in FIPS mode
    },
}
```

## Troubleshooting

### No Mutual Cipher Suites

If handshake fails with "no cipher suite supported by both client and server":

1. Check that both client and server have at least one common cipher suite
2. Verify FIPS mode restrictions haven't filtered out all configured suites
3. Ensure configured cipher suite IDs are valid and supported
