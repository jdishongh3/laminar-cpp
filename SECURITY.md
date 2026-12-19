# Security Policy & Responsible Disclosure

## Defensive Scope

`laminar-cpp` (`https://github.com/jdishongh3/laminar-cpp`) is a defensive, zero-dependency C++20 streaming security inspection engine providing:
- Linear-time (`O(n)`) Thompson NFA -> DFA compilation immune to ReDoS catastrophic backtracking
- 5-lane chunk-boundary-invariant streaming de-obfuscation (UTF-8 Unicode Tags, JSON UTF-16 surrogates, 3-phase Base64, URL/Hex, and `O(1)` sliding Shannon entropy)
- Lock-free cache-aligned SPSC ring buffers (`std::atomic` acquire/release) verified under ASan, UBSan, and ThreadSanitizer
- Tamper-evident FIPS 180-4 SHA-256 forensic stream receipts

All adversarial fixtures included in `src/chaos.cpp` and `tests/test_laminar.cpp` are synthetic self-contained validation payloads designed solely to prove chunk-invariance, de-obfuscation, and ReDoS immunity.

## Reporting a Vulnerability

If you discover a memory-safety issue, chunk-boundary evasion bypass, DFA compilation DoS, or data race in `laminar-cpp`, please report it privately via a GitHub Security Advisory at:
`https://github.com/jdishongh3/laminar-cpp/security/advisories/new`
