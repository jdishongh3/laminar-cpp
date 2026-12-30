#include "laminar_chaos.hpp"
#include "laminar_engine.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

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

bool parse_u64_strict(std::string_view s, uint64_t& out) noexcept {
    if (s.empty()) {
        return false;
    }
    uint64_t val = 0;
    for (char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (val > (std::numeric_limits<uint64_t>::max() - digit) / 10u) {
            return false;
        }
        val = val * 10u + digit;
    }
    out = val;
    return true;
}

std::string json_escape(std::string_view in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (char ch : in) {
        const unsigned char c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20u) {
                    char buf[7]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

// O(1)-memory streaming reader feeding arbitrary streams into LaminarSession.
// Returns false on underlying stream I/O error (fail-closed).
bool stream_into_session(
    std::istream& is,
    laminar::LaminarSession& sess,
    std::size_t chunk_sz
) {
    constexpr std::size_t kDefaultBufSize = 65536u;
    constexpr std::size_t kMaxChunkBufSize = 1024u * 1024u;
    const std::size_t buf_cap = (chunk_sz == 0)
        ? kDefaultBufSize
        : std::min<std::size_t>(chunk_sz, kMaxChunkBufSize);

    std::vector<uint8_t> buf(buf_cap);
    bool fed_any = false;

    while (is) {
        std::size_t filled = 0;
        if (chunk_sz == 0) {
            is.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf_cap));
            filled = static_cast<std::size_t>(is.gcount());
        } else {
            // Fill exact chunk_sz (up to buf_cap) across short reads when simulating chunking.
            while (filled < buf_cap && is) {
                is.read(
                    reinterpret_cast<char*>(buf.data() + filled),
                    static_cast<std::streamsize>(buf_cap - filled)
                );
                const auto got = static_cast<std::size_t>(is.gcount());
                if (got == 0) {
                    break;
                }
                filled += got;
            }
        }
        if (is.bad()) {
            return false;
        }
        if (filled == 0) {
            break;
        }
        fed_any = true;
        sess.feed_chunk(std::span<const uint8_t>(buf.data(), filled), laminar::TurnPlane::Context);
    }

    if (is.bad()) {
        return false;
    }

    if (!fed_any && chunk_sz == 0) {
        sess.feed_chunk(std::span<const uint8_t>{}, laminar::TurnPlane::Context);
    }
    return true;
}

bool write_report_atomic(const std::string& report_path, const std::string& html) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path dst(report_path);
    const fs::file_status st = fs::status(dst, ec);
    const bool use_atomic = !ec && (st.type() == fs::file_type::not_found ||
                                    st.type() == fs::file_type::regular);
    if (!use_atomic) {
        std::ofstream ofs(report_path, std::ios::binary);
        if (!ofs) return false;
        ofs << html;
        ofs.flush();
        return ofs.good();
    }

    const auto stamp = static_cast<uint64_t>(
        std::chrono::steady_clock::now().time_since_epoch().count()
    );
    const fs::path tmp = fs::path(report_path + ".laminar." + std::to_string(stamp) + ".tmp");
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) return false;
        ofs << html;
        ofs.flush();
        if (!ofs.good()) {
            fs::remove(tmp, ec);
            return false;
        }
    }
    fs::rename(tmp, dst, ec);
    if (ec) {
        fs::remove(tmp, ec);
        return false;
    }
    return true;
}

int run_cli(int argc, char** argv) {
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
        if (argc > 3) {
            std::cerr << "Error: unexpected extra argument for prove-invariance: " << argv[3] << "\n";
            return 2;
        }
        uint32_t trials = 500;
        if (argc >= 3) {
            uint64_t parsed = 0;
            if (!parse_u64_strict(argv[2], parsed) || parsed == 0 ||
                parsed > std::numeric_limits<uint32_t>::max()) {
                std::cerr << "Error: invalid trial count (expected positive uint32): "
                          << argv[2] << "\n";
                return 2;
            }
            trials = static_cast<uint32_t>(parsed);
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
            const std::string_view arg(argv[i]);
            if (arg == "--report") {
                if (i + 1 >= argc) {
                    std::cerr << "Error: --report requires an output file path\n";
                    return 2;
                }
                report_path = argv[++i];
            } else {
                std::cerr << "Error: unknown option for chaos: " << arg << "\n";
                return 2;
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
            if (!write_report_atomic(report_path, laminar::render_chaos_html_report(sum))) {
                std::cerr << "Error: cannot write report output path: " << report_path << "\n";
                return 2;
            }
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
        bool target_set = false;
        bool end_of_opts = false;
        for (int i = 2; i < argc; ++i) {
            const std::string_view arg(argv[i]);
            if (!end_of_opts && arg == "--") {
                end_of_opts = true;
                continue;
            }
            if (!end_of_opts && arg == "--chunk") {
                if (i + 1 >= argc) {
                    std::cerr << "Error: --chunk requires a non-negative integer size\n";
                    return 2;
                }
                uint64_t parsed = 0;
                if (!parse_u64_strict(argv[++i], parsed)) {
                    std::cerr << "Error: invalid --chunk size: " << argv[i] << "\n";
                    return 2;
                }
                chunk_sz = static_cast<std::size_t>(parsed);
            } else if (!end_of_opts && arg.size() > 1 && arg[0] == '-') {
                std::cerr << "Error: unknown option for scan: " << arg << "\n";
                return 2;
            } else {
                if (target_set) {
                    std::cerr << "Error: multiple input targets specified: " << arg << "\n";
                    return 2;
                }
                target = std::string(arg);
                target_set = true;
            }
        }

        laminar::LaminarSession sess(engine);
        if (target == "-") {
            if (!stream_into_session(std::cin, sess, chunk_sz)) {
                std::cerr << "Error: I/O failure while reading stdin\n";
                return 2;
            }
        } else {
            std::error_code ec;
            if (std::filesystem::is_directory(target, ec)) {
                std::cerr << "Error: input path is a directory: " << target << "\n";
                return 2;
            }
            std::ifstream ifs(target, std::ios::binary);
            if (!ifs) {
                std::cerr << "Error: cannot open input file: " << target << "\n";
                return 2;
            }
            if (!stream_into_session(ifs, sess, chunk_sz)) {
                std::cerr << "Error: I/O failure while reading input file: " << target << "\n";
                return 2;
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
            std::cout << "\n    {\"rule\": \"" << json_escape(m.rule_name) << "\", \"lane\": \""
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

}  // namespace

int main(int argc, char** argv) {
    try {
        return run_cli(argc, argv);
    } catch (const std::exception& ex) {
        std::cerr << "Fatal error: " << ex.what() << "\n";
        return 2;
    }
}
