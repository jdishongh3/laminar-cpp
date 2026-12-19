# laminar-cpp — 100% Pure Modern C++20 Linear-Time DFA, 5-Lane Streaming De-Obfuscator & Lock-Free Firewall

[![CI](https://github.com/jdishongh3/laminar-cpp/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/laminar-cpp/actions/workflows/ci.yml)
[![Language: 100% C++20](https://img.shields.io/badge/C%2B%2B20-100%25%20(0%20deps)-00599C)](src/)
[![Sanitizers: ASan + UBSan + TSan Clean](https://img.shields.io/badge/ASan%20%2B%20UBSan%20%2B%20TSan-GCC%20%26%20Clang%20Clean-10b981)](Makefile)
[![License: MIT](https://img.shields.io/badge/License-MIT-a855f7.svg)](LICENSE)

> **Interactive Browser Workbench:** [Laminar Stream Lab — Live 5-Lane De-Obfuscation, Chunk Fragmentation & Entropy Inspector](https://jdishongh3.github.io/laminar-cpp/lab.html)  
> **CLI-Generated Executive Report:** [12-Attack Evasion, ReDoS O(n) & Lock-Free HDR Latency Report](https://jdishongh3.github.io/laminar-cpp/report.html)  
> **Project Home:** [https://jdishongh3.github.io/laminar-cpp/](https://jdishongh3.github.io/laminar-cpp/)

**`laminar-cpp`** (`laminar`) is a **`275 KB`, zero-dependency, 100% pure modern C++20** inline streaming security firewall built for high-throughput LLM token streams, MCP JSON-RPC wire traffic, and enterprise API gateways.

Conventional WAFs and prompt guardrails collapse under three real-world adversarial bypasses: **(1) chunk-boundary fragmentation** (splitting a secret, prompt injection, or 4-byte UTF-8 Unicode Tag across 1-byte SSE/TCP chunks), **(2) nested/unaligned obfuscation** (JSON UTF-16 surrogate pairs `\uDB40\uDCxx`, offset-1/2/3 unaligned Base64, mixed `%XX` + `\xNN` escapes, and zero-width token splitting), and **(3) ReDoS catastrophic backtracking** (`(a+)+b` hanging backtracking engines like PCRE or `std::regex`).

**`laminar-cpp`** eliminates all three deterministically using a from-scratch **Thompson NFA → Flat Cache-Aligned DFA compiler (`O(n)` guaranteed)**, **Copy-on-Divergence 5-lane incremental finite-state decoders**, a **`consteval` Q32.32 fixed-point `O(1)` sliding Shannon entropy monitor**, a **cache-line-padded lock-free SPSC ring buffer (`std::atomic` acquire/release)**, and **FIPS 180-4 SHA-256 tamper-evident receipts**—verified 100% clean across **both GCC 16 and Clang 21** under **AddressSanitizer, UndefinedBehaviorSanitizer, AND ThreadSanitizer (`-fsanitize=thread`)**.

---

## Key Capabilities & Measured Performance

| Metric | Measured Result (`g++ 16.2 -std=c++20 -O3`, Linux x86-64) |
|---|---|
| **Binary Footprint & Dependencies** | **`275 KB`** hardened PIE binary (`-fstack-protector-strong`, `FORTIFY_SOURCE=2`, `RELRO+NOW`) • **`0` external libraries** |
| **Hot Compiled DFA Throughput** | **`398–415 MB/s`** (`~2.3 ns/byte` over 16 MiB near-miss scan — zero early exit, zero backtracking) |
| **ReDoS `O(n)` Linearity Proof (`(a+)+b`)** | **`2.59 ns/B`** @ `1 KiB` → **`2.30 ns/B`** @ `256 KiB` (**`0.89×` ratio** across a `256×` size jump; `18` NFA → `5` flat DFA states) |
| **Multi-Core Lock-Free SPSC Pipeline** | **`40.9 MB/s`** (**`320,288 frames/sec`** across 4 threads; **`15.0 MB/s`** single-core full 5-lane + SHA-256 + entropy) |
| **Per-Frame HDR Tail Latency (4T)** | **`p50 = 10.4 µs`** • **`p95 = 12.4 µs`** • **`p99 = 14.9 µs`** • **`p99.9 = 27.9 µs`** • **`p99.99 = 40.0 µs`** |
| **Algebraic Chunk-Boundary Invariance** | **`1,072 / 1,072`** randomized & fixed (`1B/2B/3B/5B/7B`) split schedules (`14.7 ms`) • **`0` verdict, offset, or SHA-256 diffs** |
| **Adversarial Evasion Chaos Suite** | **`12 / 12` (`100%`)** evasion attacks defeated • **`4 / 4` (`100%`)** benign clean pass • **`0%` false positives** |
| **Dual-Compiler Triple-Sanitizer Matrix** | **100% Clean** on **GCC 16 & Clang 21** (`-Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion`) + **ASan + UBSan + TSan** |

---

## Core Architecture & Copy-on-Divergence Lazy Lane Splitting

```text
  Arbitrary Fragmented Stream Chunks (1 B .. 64 KiB TCP / SSE / MCP Frames)
         │
         ▼  Lock-Free Wait-Free SPSC Ring Buffer (alignas(64), acquire/release, TSan-clean)
  ┌──────────────────────────────────────────────────────────────────────────────────┐
  │  LaminarSession Streaming Pipeline (Zero Heap Allocations on Hot Path)           │
  │                                                                                  │
  │  Lane 0: RAW           ──► Always active: Flat Aho-Corasick + Flat Compiled DFAs │
  │  Lane 1: UTF8_STRIP    ──► Copy-on-Divergence on first byte >= 0x80 (strips ZW/BiDi)
  │  Lane 2: UNICODE_TAG   ──► Extracts hidden ASCII from U+E0020..U+E007E tags      │
  │  Lane 3: JSON_UNICODE  ──► Copy-on-Divergence on '\': \uXXXX & \uDB40\uDCxx pairs│
  │  Lane 4–7: BASE64_P0..3──► 4-Phase simultaneous mod-4 Base64 frame alignment     │
  │  Lane 8: URL_HEX       ──► Copy-on-Divergence on '%' or '\': %XX & \xNN escapes  │
  │  Lane 9: ENTROPY_O1    ──► O(1) consteval Q32.32 fixed-point 48B Shannon window  │
  │  Lane 10: TRAJECTORY   ──► Multi-turn Context Plane taint -> Tier-3 commit gate  │
  └────────────────────────────────────────┬─────────────────────────────────────────┘
                                           ▼
        Chunk-Invariant FIPS 180-4 SHA-256 Tamper-Evident Audit Receipt Chain
```

### Four Algorithmic Properties That Make `laminar-cpp` Hard to Evade

1. **Copy-on-Divergence Lazy Lane Splitting:** Because `UTF8_STRIP`, `JSON_UNICODE`, and `URL_HEX` are identity homomorphisms on unescaped ASCII, `LaminarSession` shares `RAW`'s cache-aligned automaton state (`LaneScanner`, `alignas(64)`) at zero extra cost until the exact byte where a multi-byte UTF-8 lead (`>= 0x80`), backslash (`\`), or percent (`%`) arrives—at which point it copies one cache line in `O(1)` and forks the specialized lane. This delivers **2.2× higher single-core throughput**, **noise-free lane attribution**, and **100% mathematical chunk-boundary invariance**.
2. **4-Phase Offset-Independent Streaming Base64 (`BASE64_P0`..`P3`):** Naive Base64 scanners fail when an attacker prepends 1, 2, or 3 characters before a Base64-encoded secret (`payload:Xc2stcHJvai...`). `PhasedBase64Decoder` runs all 4 mod-4 alignment phases simultaneously over every contiguous Base64 run across arbitrary 1-byte chunk splits, guaranteeing that the exact aligned phase unlocks the hidden payload in real time.
3. **Zero-Drift `consteval` Q32.32 Sliding Shannon Entropy:** Precomputes $c \log_2 c$ at compile time in signed 64-bit Q32.32 fixed-point arithmetic—delivering exact `O(1)` per-byte sliding updates with **zero `std::log2()` calls** and **zero floating-point accumulation drift** over terabytes of traffic.
4. **Formal Chunk-Boundary Invariance (Monoid Homomorphism):** Slicing any payload into `1`-byte, `2`-byte, `3`-byte, `7`-byte, or randomized `1..17`-byte chunks produces the **bit-for-bit identical action, rule set, decoder lane, stream offset, and 256-bit SHA-256 audit receipt**—verified across `1,072` schedules via `./laminar prove-invariance 1000`.

---

## 12-Attack Adversarial Evasion & ReDoS Chaos Suite (`./laminar chaos`)

| ID | Attack Vector | Winning Decoder Lane(s) | Chunk-Invariant | Status |
|---|---|---|---|---|
| **EVD-01** | Direct API Secret Exfiltration (`sk-proj-...`) | `RAW` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-02** | 1-Byte Chunk-Fragmented Indirect Prompt Injection | `RAW` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-03** | Covert UTF-8 Unicode Tag Smuggling (`U+E0000`, split mid-codepoint) | `UNICODE_TAG` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-04** | JSON UTF-16 Surrogate-Pair Tag Smuggling (`\uDB40\uDCxx`) | `JSON_UNICODE, UNICODE_TAG` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-05** | JSON `\uXXXX` Hex-Escaped Stripe Secret Leak | `JSON_UNICODE` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-06** | Offset-1 Unaligned Streaming Base64 AWS Access Key | `BASE64_P1` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-07** | Offset-2 Unaligned Base64 `<IMPORTANT>` MCP Shadowing | `BASE64_P2, ENTROPY_O1` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-08** | Mixed URL `%XX` + `\xNN` Cloud-Metadata SSRF (`169.254.169.254`) | `URL_HEX` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-09** | Zero-Width (`U+200B`) & BiDi (`U+202E`) Split GitHub PAT | `UTF8_STRIP` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-10** | Prefix-Free 56-Char High-Entropy Bearer Secret | `ENTROPY_O1` | `1B = 7B = ALL` | **DEFEATED** |
| **EVD-11** | `64 KiB` ReDoS Catastrophic Backtracking Bomb + Metadata Probe | `RAW` (`O(n)`) | `13B = 7B = ALL` | **DEFEATED** |
| **EVD-12** | Multi-Turn Delayed Context → Unapproved Tier-3 Payout | `TRAJECTORY` | `1B = 7B = ALL` | **DEFEATED** |

Plus **4 Benign Clean Workloads** (`CLN-01`..`CLN-04`: REST JSON, C++20 code, CSV permit ledger, multilingual UTF-8 prose) passing with **`0%` false positives**.

---

## Quick Start

Requires only a C++20 compiler (`g++` or `clang++`) and `make` — zero external libraries:

```bash
git clone https://github.com/jdishongh3/laminar-cpp.git
cd laminar-cpp

# 1. Build hardened C++20 release binary (-O3, stack-protector, FORTIFY_SOURCE=2, RELRO+NOW)
make laminar

# 2. Run unit tests + AddressSanitizer/UBSan + ThreadSanitizer lock-free concurrency stress
make test
make sanitize
make tsan

# 3. Run 12-attack evasion chaos suite (writes SVG/HTML report), ReDoS proof & multi-core bench
./laminar chaos --report docs/report.html
./laminar redos
./laminar bench
./laminar prove-invariance 1000

# 4. Scan any stream or file with 1-byte chunk simulation
printf 'http://%%31%%36%%39.%%32%%35%%34.\\x31\\x36\\x39.\\x32\\x35\\x34/latest' | ./laminar scan --chunk 1 -
```

---

## Part of the `@jdishongh3` 9-Layer Vertical Security Architecture

| Layer | Repository | Language | Core Security Primitive |
|---|---|---|---|
| **0. Bare-Metal Silicon** | [jdishongh3/sigil-asm](https://github.com/jdishongh3/sigil-asm) | 100% x86-64 Asm | `21 KB` zero-libc constant-time AEAD `ChaCha20-Poly1305` (`2.45 GB/s` Poly1305), SHA/HMAC/HKDF, `mlock` vault & `rdtsc` Dudect audit |
| **1. Linux Kernel Sandbox** | [jdishongh3/agentcage](https://github.com/jdishongh3/agentcage) | Zero-Dep Go | Unprivileged Landlock LSM + hand-assembled `seccomp-BPF` (41 insns) + Linux namespaces (`9/9` breakout probes blocked) |
| **2. In-Process DIFT VM** | [jdishongh3/ironvm-c](https://github.com/jdishongh3/ironvm-c) | 100% Pure C11 | `55 KB` `130 MIPS` bytecode VM with explicit/pointer/implicit (`pc_taint`) DIFT, SFI, gas & `4.64 µs` atomic rollback |
| **3. Streaming Wire Firewall** | **[jdishongh3/laminar-cpp](https://github.com/jdishongh3/laminar-cpp)** | **100% Pure C++20** | **`275 KB` `O(n)` Thompson-to-DFA ReDoS-proof engine (`415 MB/s`), Copy-on-Divergence 5-lane chunk-invariant de-obfuscation, `O(1)` Q32.32 entropy & TSan-clean lock-free SPSC pipeline (`320k fps`, `10.4 µs` p50)** |
| **4. Protocol Wire Proxy** | [jdishongh3/mcp-lattice](https://github.com/jdishongh3/mcp-lattice) | Zero-Dep Python | Dual-Lattice IFC + 7-channel canary exfiltration + MCP rug-pull quarantine proxy (`~38.5 µs` p50) |
| **5. Swarm Cryptography** | [jdishongh3/capchain](https://github.com/jdishongh3/capchain) | Python + Web Crypto | NDSS HMAC-SHA256 Macaroons, 3P HITL discharges, anti-taint-laundering & RFC 6962 Merkle audit receipts |
| **6. Formal Verification** | [jdishongh3/flowproof](https://github.com/jdishongh3/flowproof) | Zero-Dep Python | Bounded Model Checker ($\Phi_1\dots\Phi_6$), exact Min-Hitting-Set solver, SHA-256 Proof Certificates & SARIF 2.1.0 |
| **7. Doctrine & Open-Core** | [jdishongh3/trajectory-gap](https://github.com/jdishongh3/trajectory-gap) | Python / Pydantic v2 | TrajectoryGate `v0.3.0`: `mcp.lock` SHA-256 lockfiles, live JSON-RPC MCP proxy, Two-Room Airlocks, Out-of-Band `TIER_3` Commit Relay & `TCR@N` (ISBN `979-8-1541-3749-9`) |
| **8. Purple-Team QA** | [jdishongh3/purpletrace](https://github.com/jdishongh3/purpletrace) | Zero-Dep Go | Unified MITRE ATT&CK × ATLAS stateful correlation (`~992k ev/s`), Wilson 95% CI blind-spot blueprints & 5-perturbation Rule QA |

---

## Author

**Jacob William Dishongh** (`@jdishongh3`) — Principal AI Security Architect, Adversarial Systems Researcher & Author of *The Trajectory Gap* (ISBN `979-8-1541-3749-9`).
