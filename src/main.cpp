#include "laminar_chaos.hpp"
#include "laminar_engine.hpp"

#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

namespace {

void print_usage() {
    std::cout
        << "laminar-cpp v" << laminar::kVersion
        << " — Zero-Dependency C++20 Linear-Time DFA & Lock-Free Streaming Firewall\n"
        << "Usage:\n"
        << "  laminar chaos [--report <path.html>]   Run 12-attack evasion suite, ReDoS proof & bench\n"
        << "  laminar bench                          Run hot-DFA, single-core & multi-core SPSC bench\n"
        << "  laminar redos                          Run O(n) linear-time ReDoS scaling verification\n"
        << "  laminar prove-invariance [trials]      Run randomized chunk-boundary invariance fuzzer\n"
        << "  laminar scan [--chunk N] [file|-]      Inspect stream/file across all 5 decoder lanes\n"
        << "  laminar version                        Print version and compiler metadata\n";
}

}  // namespace

int main(int argc, char** argv) {
    const std::string_view cmd = (argc >= 2) ? std::string_view(argv[1]) : std::string_view("chaos");

    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        print_usage();
        return 0;
    }

    if (cmd == "version") {
        std::cout << "laminar-cpp " << laminar::kVersion << " (C++20, zero external dependencies)\n";
        return 0;
    }

    const laminar::LaminarEngine engine = laminar::LaminarEngine::build_default();

    if (cmd == "redos") {
        const auto r = laminar::run_redos_benchmark();
        std::cout << "=== ReDoS Linear-Time O(n) Verification ===\n";
        std::cout << "Pattern: " << r.pattern << " (NFA states=" << r.nfa_states
                  << ", Flat DFA states=" << r.dfa_states << ")\n";
        for (const auto& pt : r.points) {
            std::cout << "  Input=" << std::setw(7) << pt.input_bytes << " B  |  "
                      << std::setw(8) << pt.elapsed_ns << " ns  |  "
                      << std::fixed << std::setprecision(2) << pt.ns_per_byte << " ns/byte\n";
        }
        std::cout << "Linearity ratio (256 KiB / 1 KiB ns/B): " << std::fixed << std::setprecision(2)
                  << r.linearity_ratio << "x  [" << (r.linear_verified ? "PASS O(n)" : "FAIL") << "]\n";
        return r.linear_verified ? 0 : 1;
    }

    if (cmd == "bench") {
        const auto b = laminar::run_pipeline_benchmark(engine);
        std::cout << "=== Laminar C++20 Performance & Lock-Free Multi-Core Benchmark ===\n";
        std::cout << std::fixed << std::setprecision(1);
        std::cout << "  Hot Compiled DFA Throughput:    " << b.dfa_hot_mb_s << " MB/s ("
                  << (b.dfa_hot_bytes / (1024u * 1024u)) << " MiB scanned)\n";
        std::cout << "  Single-Core 5-Lane Full Scan:   " << b.single_core_mb_s << " MB/s ("
                  << (b.single_core_bytes / (1024u * 1024u)) << " MiB scanned)\n";
        std::cout << "  Multi-Core Lock-Free SPSC (" << b.worker_threads << "T): "
                  << b.multicore_mb_s << " MB/s  (" << std::setprecision(0)
                  << b.multicore_fps << " frames/sec, " << b.multicore_frames << " frames)\n";
        std::cout << "  Per-Frame Latency (HDR, ns):    p50=" << b.frame_latency.p50_ns
                  << "  p95=" << b.frame_latency.p95_ns
                  << "  p99=" << b.frame_latency.p99_ns
                  << "  p99.9=" << b.frame_latency.p999_ns
                  << "  p99.99=" << b.frame_latency.p9999_ns
                  << "  max=" << b.frame_latency.max_ns << "\n";
        return 0;
    }

    if (cmd == "prove-invariance") {
        uint32_t trials = 500;
        if (argc >= 3) {
            trials = static_cast<uint32_t>(std::stoul(argv[2]));
        }
        const auto p = laminar::run_chunk_invariance_proof(engine, trials);
        std::cout << "=== Algebraic Chunk-Boundary Invariance Proof ===\n";
        std::cout << "  Payloads tested:        " << p.payloads_tested << "\n";
        std::cout << "  Split schedules tested: " << p.split_schedules_tested << "\n";
        std::cout << "  Verdict/Hash diffs:     " << p.mismatches << "\n";
        std::cout << "  Elapsed:                " << std::fixed << std::setprecision(2)
                  << p.elapsed_ms << " ms\n";
        return (p.mismatches == 0) ? 0 : 1;
    }

    if (cmd == "chaos") {
        std::string report_path;
        for (int i = 2; i < argc; ++i) {
            if (std::string_view(argv[i]) == "--report" && i + 1 < argc) {
                report_path = argv[++i];
            }
        }
        const auto sum = laminar::run_chaos_suite(engine);
        std::cout << "=== Laminar C++20 12-Attack Adversarial Evasion & ReDoS Suite ===\n";
        for (const auto& r : sum.attacks) {
            std::cout << "  [" << (r.passed ? "DEFEATED" : "MISSED  ") << "] " << r.id << " "
                      << r.name << "  | lanes=" << r.matched_lanes
                      << " | inv=" << ((r.chunk_1b_invariant && r.chunk_7b_invariant) ? "OK" : "FAIL")
                      << " | sha256=" << r.audit_digest_hex << "\n";
        }
        std::cout << "--- Benign Workloads (0% False-Positive Gate) ---\n";
        for (const auto& r : sum.benign) {
            std::cout << "  [" << (r.passed ? "CLEAN   " : "FALSEPOS") << "] " << r.id << " "
                      << r.name << "  | inv="
                      << ((r.chunk_1b_invariant && r.chunk_7b_invariant) ? "OK" : "FAIL")
                      << " | sha256=" << r.audit_digest_hex << "\n";
        }
        std::cout << "Summary: Attacks=" << sum.attacks_defeated << "/" << sum.attacks.size()
                  << " | Benign=" << sum.benign_passed << "/" << sum.benign.size()
                  << " | Invariance=" << sum.invariance.split_schedules_tested
                  << " schedules (" << sum.invariance.mismatches << " diffs)"
                  << " | HotDFA=" << std::fixed << std::setprecision(0) << sum.bench.dfa_hot_mb_s << " MB/s"
                  << " | MultiCore=" << std::setprecision(1) << sum.bench.multicore_mb_s << " MB/s ("
                  << sum.bench.worker_threads << "T)\n";

        if (!report_path.empty()) {
            std::ofstream ofs(report_path, std::ios::binary);
            if (!ofs) {
                std::cerr << "Error: cannot open report output path: " << report_path << "\n";
                return 2;
            }
            ofs << laminar::render_chaos_html_report(sum);
            std::cout << "HTML/SVG executive report written to: " << report_path << "\n";
        }

        const bool all_ok =
            (sum.attacks_defeated == sum.attacks.size()) &&
            (sum.benign_passed == sum.benign.size()) &&
            (sum.invariance.mismatches == 0) &&
            sum.redos.linear_verified;
        return all_ok ? 0 : 1;
    }

    if (cmd == "scan") {
        std::size_t chunk_sz = 0;
        std::string target = "-";
        for (int i = 2; i < argc; ++i) {
            if (std::string_view(argv[i]) == "--chunk" && i + 1 < argc) {
                chunk_sz = std::stoull(argv[++i]);
            } else {
                target = argv[i];
            }
        }
        std::string input;
        if (target == "-") {
            input.assign(std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>());
        } else {
            std::ifstream ifs(target, std::ios::binary);
            if (!ifs) {
                std::cerr << "Error: cannot open input file: " << target << "\n";
                return 2;
            }
            input.assign(std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>());
        }

        laminar::LaminarSession sess(engine);
        if (chunk_sz == 0 || chunk_sz >= input.size()) {
            sess.feed_chunk(input, laminar::TurnPlane::Context);
        } else {
            for (std::size_t off = 0; off < input.size(); off += chunk_sz) {
                sess.feed_chunk(
                    std::string_view(input).substr(off, std::min(chunk_sz, input.size() - off)),
                    laminar::TurnPlane::Context
                );
            }
        }
        const auto v = sess.finalize();
        std::cout << "{\n"
                  << "  \"action\": \"" << laminar::action_name(v.action) << "\",\n"
                  << "  \"bytes_inspected\": " << v.bytes_inspected << ",\n"
                  << "  \"chunks_inspected\": " << v.chunks_inspected << ",\n"
                  << "  \"peak_entropy_bits\": " << std::fixed << std::setprecision(3) << v.peak_entropy_bits << ",\n"
                  << "  \"audit_chain_sha256\": \"" << laminar::Sha256::to_hex(v.audit_chain_sha256) << "\",\n"
                  << "  \"matches\": [";
        for (std::size_t i = 0; i < v.matches.size(); ++i) {
            const auto& m = v.matches[i];
            if (i > 0) std::cout << ",";
            std::cout << "\n    {\"rule\": \"" << m.rule_name << "\", \"lane\": \""
                      << laminar::lane_name(m.lane) << "\", \"severity\": \""
                      << laminar::severity_name(m.severity) << "\", \"offset\": "
                      << m.stream_offset << "}";
        }
        std::cout << (v.matches.empty() ? "]\n}\n" : "\n  ]\n}\n");
        return v.blocked() ? 1 : 0;
    }

    std::cerr << "Unknown command: " << cmd << "\n";
    print_usage();
    return 2;
}
