# Probe guide

## What this tool does

`pqc-bench probe` connects to a TLS endpoint and finds out what it actually negotiates. Not what a scanner says it supports, not what a library version implies â€” what actually happens on the wire.

Discovery tools tell you "this server has OpenSSL 3.5 installed." That's useful but incomplete. The server might have a pinned group list that excludes hybrids. A middlebox might drop the supported_groups extension. The certificate chain might still use a P-256 CA that Chrome will distrust in March 2027. The only way to know is to connect and see.

## Quick start

```bash
# Test against local OpenSSL (no network, no scope file needed)
pqc-bench probe --lab

# Test a server on this machine (loopback needs no scope file)
pqc-bench probe 127.0.0.1:4433

# Test a real endpoint (scope file required)
pqc-bench probe myserver.example.com:443 --scope scope.yaml

# Generate reports
pqc-bench probe --lab --html report.html --json results.json
```

Here is a live run against Go's `crypto/tls` server with its default settings (the Docker image in [`interop/`](../interop/README.md)):

```
$ pqc-bench probe 127.0.0.1:4441
pqc-bench probe — 127.0.0.1:4441

  ✅ group_negotiation         6/8 groups negotiated successfully
  ✅ hrr                       Server sent HelloRetryRequest for X25519MLKEM768
  ✅ split_clienthello         Split + padded ClientHello completed
  ✅ modulus_check             Server correctly rejected invalid ML-KEM key (coefficient >= q)
  ✅ wrong_length              Truncated: rejected, All-zero: rejected
  ⚠️ p256_ca_detection         P-256 keys detected in 1 certificate(s)
  ✅ flight_size               S→C: 1,750 bytes, C→S: 1,395 bytes (X25519MLKEM768)
  ✅ tls12_fallback            TLS 1.2 refused; TLS 1.3 only

  7 passed, 0 failed, 1 flagged — 8 tests

  This is a capability statement — the server can negotiate these configurations, not that it always will.
```

Go doesn't implement pure MLKEM768 and doesn't enable MLKEM1024 by default, hence 6/8. It asked for the hybrid key share (HelloRetryRequest), rejected both malformed keys, and refuses TLS 1.2. The flag is its self-signed P-256 certificate.

## The 8 tests

Against a live server, tests that need a group the server doesn't negotiate are **skipped** (âž–) rather than passed or failed. A server with only MLKEM1024, for example, can't be given an invalid ML-KEM-768 key, so the modulus check is skipped. The group negotiation sweep runs first and decides this.

### 1. Group negotiation

Sends one ClientHello per key exchange group and records which ones the server accepts.

Groups tested: X25519, X25519MLKEM768, SecP256r1MLKEM768, MLKEM768, SecP384r1MLKEM1024, MLKEM1024, secp256r1, secp384r1.

**Why it matters:** passive traffic observation can't see which groups a server supports â€” only which one was negotiated in a given session. Active probing reveals the full set. Cloudflare found that active probing discovers PQ support that never appears in traffic logs.

### 2. HelloRetryRequest (HRR)

Offers `[X25519MLKEM768, X25519]` in the supported_groups extension but only includes an X25519 key share. A server that prefers hybrid should respond with a HelloRetryRequest asking the client to send the hybrid key share. A server that silently accepts the classical key share has the [openssl#34325](https://github.com/openssl/openssl/issues/34325) behavior.

**Why it matters:** this is a silent downgrade. The server supports hybrid, the client supports hybrid, but the handshake ends up classical because the server didn't ask for the right key share.

**How to read it:** âœ… the server sent a HelloRetryRequest for the hybrid. âš  it took the X25519 share without asking: legal TLS, but a downgrade (OpenSSL 3.5 and wolfSSL both do this). Skipped if the server doesn't negotiate X25519MLKEM768 at all.

### 3. Split ClientHello

Sends a ClientHello split across 2-3 TCP segments, padded to 1.5-2.5 KB. The handshake should still complete.

**Why it matters:** hybrid key exchanges make the ClientHello larger (~1,500 bytes vs ~300 bytes for classical). Some servers, middleboxes, and load balancers fail when the ClientHello doesn't fit in one TCP segment. Real-world failures include Apple OS 26 devices, api.anthropic.com, and various middleboxes documented at [tldr.fail](https://tldr.fail).

### 4. Modulus check

Generates a valid ML-KEM-768 encapsulation key, sets one polynomial coefficient to 3329 (= q, out of range), and offers it in a key share: alone for MLKEM768, or as the ML-KEM part of X25519MLKEM768 or SecP256r1MLKEM768, whichever the server negotiates. A correct implementation rejects this per FIPS 203 Section 7.2.

**Why it matters:** the modulus check is a required input validation step. An implementation that skips it may accept malformed keys that could be crafted to leak information.

### 5. Wrong-length key share

Sends key shares with incorrect lengths and an all-zero X25519 public key. Both must be rejected per RFC 8446.

**Why it matters:** basic protocol conformance. Accepting malformed key shares is a protocol violation that could indicate deeper implementation issues.

**A failed handshake is only a rejection if the server is still there.** After each malformed handshake in tests 4 and 5, the probe runs a valid handshake on the same group. If that fails too, the result is **inconclusive**, not a pass: the server may have crashed, or a proxy in front of a dead backend may be accepting connections and closing them, which looks exactly like a rejection. (wolfSSL's example server, which exits after any failed handshake, shows up this way.) If you see "inconclusive", check whether the server process survived; a server that crashes on a malformed key share is a finding in itself.

### 6. P-256 CA detection

Fetches the certificate chain the server sends (through Python's OpenSSL, without verifying it) and reports every certificate with a P-256 (secp256r1) key.

**Why it matters:** Chrome, Edge, and Apple will distrust P-256 CA keys starting March 2027. Windows removes P-256 roots in February 2027. If your chain includes a P-256 CA, connections from these clients will fail after those dates.

### 7. Flight size

Measures the bytes sent by the server in its first flight (ServerHello through Finished) and checks whether it exceeds:
- The TCP initial congestion window (14,480 bytes, RFC 6928)
- The QUIC 3x amplification budget

**Why it matters:** if the server's first flight exceeds the congestion window, it won't fit in one network burst. The remaining bytes wait for the client's ACK, adding one full round trip to the handshake. With ML-DSA-65 certificates, the server typically sends 14,500-15,700 bytes â€” just over the limit.

### 8. TLS 1.2 fallback

Offers TLS 1.2 alone (no TLS 1.3) and records whether the server accepts it. âš  means it does; âœ… means it refused. If the probe can't connect at all, the result is a failure that says so, never "refused".

**Why it matters:** ML-KEM hybrid groups are TLS-1.3-only. Any endpoint that still accepts TLS 1.2 has a structural path to classical key exchange, regardless of its TLS 1.3 configuration. It's flagged rather than failed because keeping TLS 1.2 for old clients is common and often deliberate. In `--lab` this test runs against a TLS 1.2-only server, so it always shows âš .

## Output

### Terminal

One line per test: âœ… pass, âŒ fail, âš  flagged (worth knowing, not a failure), âž– skipped (doesn't apply to this server's groups). Then a summary line.

The output ends with a reminder: "This is a capability statement â€” the server can negotiate these configurations, not that it always will." A probe shows what's possible. Traffic monitoring (`verify`) shows what's happening.

### HTML (`--html report.html`)

Self-contained HTML with inline CSS. Includes all test results, explanations, and the capability statement caveat.

### JSON (`--json results.json`)

CycloneDX 1.6-compatible JSON with crypto properties. Designed to round-trip with discovery CBOMs, so `probe` results can feed into existing inventory and compliance tools.

## Authorization and scope

`probe` sends real TLS handshakes, including deliberately malformed ones. It is a security testing tool, not a scanner. It will only connect to targets you explicitly authorize.

**Lab mode (`--lab`):** runs all tests against an in-process OpenSSL server via MemoryBIO. No network, no scope file needed. Use this for development, CI, and demos.

**Loopback targets** (`localhost`, `127.0.0.1`, `::1`) need no scope file: they're your own machine.

**Any other target:** requires a scope file listing it. The check happens before any connection is made.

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

- **Tested against OpenSSL, Go, BoringSSL and wolfSSL servers.** Results are in [`interop/`](../interop/README.md). Not yet against rustls, NSS, IIS/Schannel, Java, or CDNs and load balancers.
- **One connection per handshake, about 20 in total.** Rate limiting or a WAF can turn rejections into resets; the liveness check in tests 4 and 5 catches the case where the server stops answering, but not a WAF that blocks only malformed handshakes.
- **SNI is the hostname you give.** For an IP literal no SNI is sent (RFC 6066 forbids IPs there), so a server that picks a certificate or configuration by SNI may answer differently than it does for its real hostname.
- **TCP only.** QUIC/HTTP/3 endpoints aren't probed.
- **Single endpoint per run.** Fleet-scale scanning is a future feature.
- **Capability, not policy.** Probe tells you what a server can do. It doesn't tell you what it should do â€” that's `verify` (coming soon).
- **No passive observation.** Probe actively connects. It doesn't watch existing traffic. For that, use pcap analysis via `verify`.

## Command reference

```bash
# Lab mode (no network)
pqc-bench probe --lab
pqc-bench probe --lab --html report.html
pqc-bench probe --lab --json results.json

# Real endpoint
pqc-bench probe 127.0.0.1:4433                       # loopback: no scope file
pqc-bench probe target.example.com --scope scope.yaml # port defaults to 443
pqc-bench probe [2001:db8::10]:8443 --scope scope.yaml

# Options
pqc-bench probe 127.0.0.1:4433 --timeout 5   # per-connection timeout in seconds
pqc-bench probe --help                    # all options
```
