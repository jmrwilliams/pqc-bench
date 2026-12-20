# Probe guide

## What this tool does

`pqc-bench probe` connects to a TLS endpoint and finds out what it actually negotiates. Not what a scanner says it supports, not what a library version implies — what actually happens on the wire.

Discovery tools tell you "this server has OpenSSL 3.5 installed." That's useful but incomplete. The server might have a pinned group list that excludes hybrids. A middlebox might drop the supported_groups extension. The certificate chain might still use a P-256 CA that Chrome will distrust in March 2027. The only way to know is to connect and see.

## Quick start

```bash
# Test against local OpenSSL (no network, no scope file needed)
pqc-bench probe --lab

# Test a real endpoint (scope file required)
pqc-bench probe myserver.example.com:443 --scope scope.yaml

# Generate reports
pqc-bench probe --lab --html report.html --json results.json
```

## The 8 tests

### 1. Group negotiation

Sends one ClientHello per key exchange group and records which ones the server accepts.

Groups tested: X25519, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, SecP384r1MLKEM1024, MLKEM1024, secp256r1, secp384r1.

**Why it matters:** passive traffic observation can't see which groups a server supports — only which one was negotiated in a given session. Active probing reveals the full set. Cloudflare found that active probing discovers PQ support that never appears in traffic logs.

### 2. HelloRetryRequest (HRR)

Offers `[X25519MLKEM768, X25519]` in the supported_groups extension but only includes an X25519 key share. A server that prefers hybrid should respond with a HelloRetryRequest asking the client to send the hybrid key share. A server that silently accepts the classical key share has the [openssl#34325](https://github.com/openssl/openssl/issues/34325) behavior.

**Why it matters:** this is a silent downgrade. The server supports hybrid, the client supports hybrid, but the handshake ends up classical because the server didn't ask for the right key share.

### 3. Split ClientHello

Sends a ClientHello split across 2-3 TCP segments, padded to 1.5-2.5 KB. The handshake should still complete.

**Why it matters:** hybrid key exchanges make the ClientHello larger (~1,500 bytes vs ~300 bytes for classical). Some servers, middleboxes, and load balancers fail when the ClientHello doesn't fit in one TCP segment. Real-world failures include Apple OS 26 devices, api.anthropic.com, and various middleboxes documented at [tldr.fail](https://tldr.fail).

### 4. Modulus check

Sends an ML-KEM encapsulation key with a polynomial coefficient ≥ q (3329). A correct implementation rejects this per FIPS 203 Section 7.2. Uses the CCTV modulus test vectors already cached in the project.

**Why it matters:** the modulus check is a required input validation step. An implementation that skips it may accept malformed keys that could be crafted to leak information.

### 5. Wrong-length key share

Sends key shares with incorrect lengths and an all-zero X25519 public key. Both must be rejected per RFC 8446.

**Why it matters:** basic protocol conformance. Accepting malformed key shares is a protocol violation that could indicate deeper implementation issues.

### 6. P-256 CA detection

Parses the server's certificate chain and reports any P-256 (secp256r1) CA key.

**Why it matters:** Chrome, Edge, and Apple will distrust P-256 CA keys starting March 2027. Windows removes P-256 roots in February 2027. If your chain includes a P-256 CA, connections from these clients will fail after those dates.

### 7. Flight size

Measures the bytes sent by the server in its first flight (ServerHello through Finished) and checks whether it exceeds:
- The TCP initial congestion window (14,480 bytes, RFC 6928)
- The QUIC 3x amplification budget

**Why it matters:** if the server's first flight exceeds the congestion window, it won't fit in one network burst. The remaining bytes wait for the client's ACK, adding one full round trip to the handshake. With ML-DSA-65 certificates, the server typically sends 14,500-15,700 bytes — just over the limit.

### 8. TLS 1.2 fallback

Offers TLS 1.2 alone (no TLS 1.3) and records whether the server accepts it.

**Why it matters:** ML-KEM hybrid groups are TLS-1.3-only. Any endpoint that still accepts TLS 1.2 has a structural path to classical key exchange, regardless of its TLS 1.3 configuration.

## Output

### Terminal

Pass/fail per test with a one-line summary. Flagged items (like P-256 CA detection) are marked with ⚠.

The output ends with a reminder: "This is a capability statement — the server can negotiate these configurations, not that it always will." A probe shows what's possible. Traffic monitoring (`verify`) shows what's happening.

### HTML (`--html report.html`)

Self-contained HTML with inline CSS. Includes all test results, explanations, and the capability statement caveat.

### JSON (`--json results.json`)

CycloneDX 1.6-compatible JSON with crypto properties. Designed to round-trip with discovery CBOMs, so `probe` results can feed into existing inventory and compliance tools.

## Authorization and scope

`probe` sends real TLS handshakes, including deliberately malformed ones. It is a security testing tool, not a scanner. It will only connect to targets you explicitly authorize.

**Lab mode (`--lab`):** runs all tests against an in-process OpenSSL server via MemoryBIO. No network, no scope file needed. Use this for development, CI, and demos.

**Real targets:** requires a scope file listing authorized targets.

```yaml
# scope.yaml: hosts you own and are authorized to test
version: 1
allow:
  - myserver.example.com   # an exact hostname
  - 192.0.2.10             # an exact IP address
  - 10.0.0.0/8             # or a whole network
```

The file must start with `version: 1`. Entries are matched against the host only (not the port), and are one of: an exact hostname, an exact IP address, or a CIDR network. Wildcards such as `*.example.com` are not supported; list each host. The scope also applies to `assure client --listen`, where it decides which *client* addresses the tool will serve.

```bash
pqc-bench probe myserver.example.com:443 --scope scope.yaml
```

Without `--scope`, the tool refuses to connect to any non-loopback target. This is deliberate. An adversarial protocol tool without authorization gating is an attack tool.

## Limitations

- **In-process only for now.** `--lab` uses MemoryBIO against OpenSSL. Testing against other stacks (BoringSSL, Go, rustls) requires Docker containers, which is planned for the calibration lab.
- **Single endpoint per run.** Fleet-scale scanning is a future feature.
- **Capability, not policy.** Probe tells you what a server can do. It doesn't tell you what it should do — that's `verify` (coming soon).
- **No passive observation.** Probe actively connects. It doesn't watch existing traffic. For that, use pcap analysis via `verify`.

## Command reference

```bash
# Lab mode (no network)
pqc-bench probe --lab
pqc-bench probe --lab --html report.html
pqc-bench probe --lab --json results.json

# Real endpoint (scope required)
pqc-bench probe target.example.com:443 --scope scope.yaml

# Options
pqc-bench probe --lab --timeout 10        # per-test timeout in seconds
pqc-bench probe --help                    # all options
```
