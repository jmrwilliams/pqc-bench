# TLS benchmark guide

## What this tool does

pqc-bench tls measures the cost of post-quantum cryptography in TLS 1.3 handshakes.

It runs handshakes for nine configurations — classical, hybrid, and fully post-quantum — and reports the latency and bytes on the wire for each. The classical configuration (X25519 + ECDSA) is the baseline. Everything else is reported as a delta from that baseline.

The goal is to answer: how much does PQC actually cost, and what does that cost look like at scale?

## Quick start

```bash
pqc-bench tls                                 # quick benchmark (500 handshakes)
pqc-bench tls -n 2000 --html report.html      # more samples, HTML report
```

## What gets tested

The tool benchmarks nine TLS 1.3 configurations covering three key exchange modes and four certificate types:

### X25519 + ECDSA
Classical baseline. X25519 key exchange with ECDSA P-256 certificates. This is what most public websites use today.

### X25519 + RSA-2048
Classical key exchange with RSA-2048 certificates. This is the common minimum for enterprise environments. RSA-2048 certificates are larger than ECDSA but much smaller than ML-DSA-65.

### X25519 + RSA-3072
Classical key exchange with RSA-3072 certificates. NIST 112-bit security equivalent. Used where compliance requires stronger classical keys.

### X25519 + RSA-4096
Classical key exchange with RSA-4096 certificates. Used in high-security environments. The largest classical certificate option.

### X25519MLKEM768 + ECDSA
Hybrid key exchange (X25519 + ML-KEM-768) with classical ECDSA certificates. This is what Chrome, Firefox, and Cloudflare negotiate today. The key exchange is bigger, but certificates stay the same size.

### MLKEM768 + ECDSA
PQ-only key exchange (ML-KEM-768, no classical X25519 fallback) with classical ECDSA certificates. Shows whether dropping X25519 saves anything compared to hybrid.

### X25519 + ML-DSA-65
Classical key exchange with post-quantum ML-DSA-65 certificates. The certificates are much larger because ML-DSA-65 public keys are 1,952 bytes and signatures are 3,309 bytes, compared to roughly 90 bytes for ECDSA.

### X25519MLKEM768 + ML-DSA-65
Fully post-quantum: hybrid key exchange (X25519 + ML-KEM-768) with ML-DSA-65 certificates. Both larger key exchange and larger certificates. This is the likely migration target for most services.

### MLKEM768 + ML-DSA-65
Everything post-quantum, no classical cryptography at all. PQ-only key exchange and PQ certificates. The end state if classical algorithms are fully deprecated.

## What the byte counts mean

When a server responds to a TLS handshake, TCP limits how many bytes it can send in the first burst. This limit is called the initial congestion window, defined in RFC 6928 as 10 segments × 1,448 bytes = 14,480 bytes.

If the server's first flight (ServerHello, certificates, etc.) fits within those 14,480 bytes, it arrives in one burst. If it exceeds that limit, the server has to wait for the client's acknowledgment before sending the rest. On a real network, that wait is one full round trip.

The report tracks two byte counts:
- **Client → Server**: what the client sends (ClientHello with key shares). Hybrid key exchange makes this larger because the client includes both X25519 and ML-KEM-768 key shares.
- **Server → Client**: what the server sends (ServerHello, certificates, signatures, Finished). ML-DSA-65 certificates make this much larger.

With ECDSA certificates, the server's response fits comfortably within the congestion window. With ML-DSA-65 certificates, it doesn't — and that extra round trip can dominate the total handshake time on high-latency connections.

## How to read the scale projections

The report includes scale projections for three connection volumes:

| Preset | Connections/day | Example |
|--------|----------------|---------|
| Small service | 10,000 | Internal API, dev environment |
| Medium service | 1,000,000 | Mid-size web application |
| Large service | 100,000,000 | CDN edge, large SaaS |

For each preset and each PQC configuration, the report calculates:

- **Extra bandwidth per day/month**: the additional bytes from PQC multiplied by the connection volume. At 100M connections/day, even small per-handshake increases add up.
- **Effective latency**: the extra CPU time per handshake, plus one full RTT if the server's response exceeds the congestion window and the baseline's does not.
- **Throughput reduction**: how many fewer handshakes per second the server can process (CPU-only, single-threaded).

## The 50ms RTT assumption

The default scale projections assume a 50ms network round trip. You can override this with `--rtt` in the `pqc-bench report` command.

## Customizing for your environment

The `pqc-bench report` command accepts environment-specific inputs that make the projections relevant to your actual setup:

```bash
pqc-bench report --html report.html \
  --label "Healthcare API Gateway" \
  --connections 2000000 \
  --rtt 20 \
  --resumption-rate 0.7 \
  --pqc-client-pct 60 \
  --egress-cost 0.09 \
  --sensitivity-years 25 \
  --peak-cps 500
```

| Option | What it does | Why it matters |
|--------|-------------|---------------|
| `--label TEXT` | Names the report | Identifies which environment this report is for |
| `--connections N` | Your daily connection volume | Scales per-handshake costs to daily/monthly totals |
| `--rtt MS` | Network round-trip time (default: 50) | The congestion window penalty is one full RTT. 20ms on a LAN vs 200ms intercontinental changes the picture completely |
| `--resumption-rate 0-1` | TLS session resumption rate | If 70% of connections resume, only 30% pay the full PQC handshake cost. Typical: 0.5-0.8 for browsers, near 0 for API-to-API |
| `--pqc-client-pct 0-100` | % of clients supporting PQC | Clients that don't support PQC fall back to classical. During rollout this might be 30-60% |
| `--egress-cost $/GB` | Cloud egress price | Turns bandwidth numbers into dollars. AWS ~$0.09/GB, GCP ~$0.08/GB, on-prem $0 |
| `--sensitivity-years N` | Data confidentiality window | Frames the "harvest now, decrypt later" risk. 5 years = moderate urgency. 25 years (health records, government) = migrate now |
| `--peak-cps N` | Peak connections/second | Checks whether your server CPU can handle PQC at peak load |
| `--chain-depth N` | Certs in server chain (default: 2) | A 3-cert chain with ML-DSA-65 is 50% more bytes than a 2-cert chain |
| `--baseline TEXT` | Baseline config name | Compare against RSA-4096 instead of ECDSA if that's what you currently run |

**Without these options**, the report uses generic presets (10K/1M/100M connections, 50ms RTT, no resumption, 100% PQC support). **With them**, it shows numbers specific to your setup.

**Example output with environment inputs:**

```
Your environment (2,000,000 connections/day, 20ms RTT):
  Session resumption: 70% → 360,000 full PQC handshakes/day
  PQC client support: 60% → 360,000 PQC + 240,000 classical

  X25519MLKEM768 + ECDSA                    777 MB/day  +0.3ms/conn  $25/yr
  X25519MLKEM768 + ML-DSA-65                5.3 GB/day  +23.0ms/conn $174/yr

  Data sensitivity: 25 years. High urgency — data captured today could be
  decrypted within its confidentiality window.
```

### Typical RTT values

| Connection type | RTT |
|----------------|-----|
| Same datacenter | 1-5ms |
| Same region (e.g., US East) | 10-20ms |
| Cross-continent | 50-100ms |
| Intercontinental | 150-250ms |
| Satellite / remote | 300ms+ |

## Command reference

```bash
# Quick benchmark (500 handshakes per config)
pqc-bench tls

# More samples for stable numbers
pqc-bench tls -n 2000

# Generate an HTML report
pqc-bench tls --html report.html

# Machine-readable JSON
pqc-bench tls --json data.json

# Both output formats
pqc-bench tls -n 2000 --html report.html --json data.json
```

You can also run TLS benchmarks as part of the combined report:

```bash
# Combined timing + TLS report
pqc-bench report --html report.html

# TLS only via the combined command
pqc-bench report --tls-only --json data.json
```

## Output formats

**Terminal:** Summary table with p50/p95 latency, byte counts, deltas from baseline, congestion window warnings, and scale projections. Good for quick checks.

**HTML (`--html`):** A self-contained report you can open in any browser or email to your team. Includes the results table, plain-language explanations of each configuration, congestion window callouts, scale projections, and environment metadata. All CSS is inline — no external dependencies.

**JSON (`--json`):** Machine-readable output with every data point, for scripting, dashboards, or comparing results across machines. Includes per-configuration latency percentiles, byte counts, negotiated parameters, scale projections, and environment info.

## How the measurement works

The TLS benchmarks use Python's `ssl` module with MemoryBIO — in-process TLS handshakes with no network involved.

Here's how it works:

1. **Certificate generation.** For each configuration, the tool generates a CA and leaf certificate using the appropriate algorithm (ECDSA P-256, RSA-2048/3072/4096, or ML-DSA-65). This happens once per configuration before measurement begins.

2. **Context setup.** Server and client `SSLContext` objects are created with TLS 1.3 only, the target key exchange group, and `num_tickets=0` (to exclude session ticket bytes from the measurement).

3. **MemoryBIO connection.** Each side gets a pair of `ssl.MemoryBIO` objects (one in, one out). The client's outgoing BIO feeds into the server's incoming BIO, and vice versa. No sockets, no TCP, no kernel involvement.

4. **Handshake loop.** The client and server take turns calling `do_handshake()`. After each call, data is shuttled from one side's outgoing BIO to the other side's incoming BIO using `_shuttle()`, counting the bytes transferred in each direction.

5. **Timing.** Each handshake is bracketed by `time.perf_counter_ns()` calls. The elapsed time covers the full handshake from ClientHello to Finished, including all the BIO shuttling.

6. **Warmup.** Before measurement, 10 warmup handshakes run (uncounted) to populate caches and stabilize performance.

7. **Aggregation.** Latency values are collected across all samples. The report shows p50 (median), p95, and p99 percentiles for latency, and median values for byte counts.

## Limitations

- **In-process only.** There is no real network, no TCP, no packet loss, no congestion. The byte counts are exact TLS record sizes, not what you'd see on the wire after TCP segmentation.

- **CPU cost only.** The latency numbers are pure computation time. Real-world handshake latency adds network round trips on top. The scale projections estimate this, but real networks have variance.

- **Single-threaded.** The benchmark runs handshakes sequentially. It doesn't measure contention under concurrent connections, connection pool behavior, or multi-core scaling.

- **Certificate generation excluded.** Certificate generation (key generation, signing) happens before measurement starts. In production, certificates are generated once and reused, so this is realistic.

- **No session resumption.** `num_tickets=0` means every handshake is a full handshake. Session resumption (which skips the certificate exchange) is not tested. PQC's byte cost matters most on full handshakes.

- **Scale projections assume uniform cost.** The projections multiply per-handshake costs by connection volume. Real traffic has variance — peak hours, geographic distribution, mixed client capabilities, connection reuse.
