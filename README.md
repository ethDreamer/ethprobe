# ethprobe

Ethereum node reachability probe - a protocol-aware tool for testing Ethereum node connectivity.

## Usage

```bash
# Probe all ports on default values
ethprobe 1.2.3.4

# Probe with identity
ethprobe --enr <ENR>
ethprobe --enode <ENODE>

# Probe specific scopes
ethprobe 1.2.3.4 consensus
ethprobe 1.2.3.4 execution
ethprobe 1.2.3.4 consensus-tcp execution-udp

# Custom ports
ethprobe 1.2.3.4 consensus --consensus-port 9001
ethprobe 1.2.3.4 execution --execution-tcp-port 30304 --execution-udp-port 30305

# With options
ethprobe 1.2.3.4 --timeout 10s --json
```

## Build

```bash
cargo build --release
```

## Features

### Protocol Validation

**Consensus Layer:**
- **consensus-tcp**: libp2p protocol handshake with noise + yamux → `ProtocolValidated`
- **consensus-udp**: discv5 discovery protocol → `ProtocolValidated`
- Requires ENR for full protocol validation
- Without ENR: falls back to transport-level checks

**Execution Layer:**
- **execution-tcp**: RLPx handshake with ECIES encryption → `ProtocolValidated`
- **execution-udp**: discv4 discovery protocol → `ProtocolValidated`
- enode URL provides identity for enhanced validation
- Without enode: discv4 works standalone, RLPx limited to transport checks

### Result Status Levels

- `ProtocolValidated` - Full protocol handshake succeeded
- `ProtocolResponsive` - Protocol-level response observed
- `TransportOpen` - TCP connected but protocol not validated
- `UnexpectedResponse` - Received unexpected protocol response
- `BlockedOrClosed` - Connection refused or network unreachable
- `TimedOut` - No response within timeout
- `Error` - Local tool error

### Identity Support

Use `--enr` for consensus nodes or `--enode` for execution nodes to enable protocol-validated probes:

```bash
ethprobe --enr enr:-Kg4Q... consensus
ethprobe --enode enode://abc123...@1.2.3.4:30303 execution
```

Identity formats provide:
- Node public key for protocol handshakes
- Advertised IP and port (overrides defaults)
- Higher confidence validation results

## Architecture

The tool implements protocol-aware probes using:
- **libp2p**: Consensus layer TCP (noise encryption, yamux multiplexing)
- **discv5**: Consensus layer UDP discovery
- **RLPx**: Execution layer TCP with ECIES encryption
- **discv4**: Execution layer UDP discovery

Crypto implementations:
- ECIES (Elliptic Curve Integrated Encryption Scheme)
- NIST SP 800-56 Concatenation KDF
- AES-128-CTR encryption
- HMAC-SHA256 authentication
