#include "laminar_ac.hpp"
#include "laminar_chaos.hpp"
#include "laminar_decoders.hpp"
#include "laminar_dfa.hpp"
#include "laminar_engine.hpp"
#include "laminar_ring.hpp"
#include "laminar_types.hpp"

#include <atomic>
#include <cmath>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

int g_tests_run = 0;
int g_tests_failed = 0;

#define EXPECT_TRUE(cond)                                                                   \
    do {                                                                                    \
        if (!(cond)) {                                                                      \
            std::cerr << "  [FAIL] " << __func__ << ":" << __LINE__ << " -> " #cond "\n";  \
            ++g_tests_failed;                                                               \
            return;                                                                         \
        }                                                                                   \
    } while (0)

#define EXPECT_EQ(a, b)                                                                     \
    do {                                                                                    \
        const auto _va = (a);                                                               \
        const auto _vb = (b);                                                               \
        if (!(_va == _vb)) {                                                                \
            std::cerr << "  [FAIL] " << __func__ << ":" << __LINE__                         \
                      << " -> " #a " != " #b "\n";                                          \
            ++g_tests_failed;                                                               \
            return;                                                                         \
        }                                                                                   \
    } while (0)

void run_test(const char* name, void (*fn)()) {
    ++g_tests_run;
    const int before = g_tests_failed;
    fn();
    if (g_tests_failed == before) {
        std::cout << "  [PASS] " << name << "\n";
    }
}

void test_sha256_nist_vectors() {
    using laminar::Sha256;
    EXPECT_EQ(
        Sha256::to_hex(Sha256::hash("")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    EXPECT_EQ(
        Sha256::to_hex(Sha256::hash("abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    EXPECT_EQ(
        Sha256::to_hex(Sha256::hash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    // Streaming 1-byte parity check
    const std::string_view msg = "laminar-cpp streaming zero-dependency sha256 verification 2026";
    Sha256 stream_h;
    for (char c : msg) {
        const uint8_t b = static_cast<uint8_t>(c);
        stream_h.update(std::span<const uint8_t>(&b, 1));
    }
    EXPECT_EQ(Sha256::to_hex(stream_h.finalize()), Sha256::to_hex(Sha256::hash(msg)));
}

void test_fixed_arena_allocator() {
    laminar::FixedArena<256> arena;
    void* p1 = arena.allocate(64, 64);
    EXPECT_TRUE(p1 != nullptr);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(p1) % 64u, 0u);
    void* p2 = arena.allocate(128, 32);
    EXPECT_TRUE(p2 != nullptr);
    void* p3 = arena.allocate(128, 16);
    EXPECT_TRUE(p3 == nullptr);  // Exceeds 256-byte cap
    arena.reset();
    EXPECT_EQ(arena.used(), 0u);
    EXPECT_TRUE(arena.allocate(256, 64) != nullptr);
}

void test_thompson_dfa_compiler_and_redos() {
    using laminar::CompiledDfa;
    using laminar::DfaCompileOptions;
    using laminar::DfaCursor;

    const auto dfa = CompiledDfa::compile("sk-(proj-|ant-)?[A-Za-z0-9_-]{8,}", {false, true, 4096});
    EXPECT_TRUE(dfa.valid());
    EXPECT_TRUE(dfa.matches("key=sk-proj-AbCd1234EfGh"));
    EXPECT_TRUE(dfa.matches("key=sk-12345678"));
    EXPECT_TRUE(!dfa.matches("key=sk-short"));

    // Streaming 1-byte cursor matches monolithic behavior identically
    DfaCursor cur(&dfa);
    const std::string_view sample = "prefix sk-ant-9876543210abcdef suffix";
    bool hit = false;
    for (char c : sample) {
        if (cur.feed_byte(static_cast<uint8_t>(c))) hit = true;
    }
    EXPECT_TRUE(hit);
    EXPECT_TRUE(cur.matched());

    // Negated class & case-insensitive test
    const auto ci_dfa = CompiledDfa::compile("secret[^0-9]+token", {true, true, 4096});
    EXPECT_TRUE(ci_dfa.matches("my SECRET___TOKEN here"));
    EXPECT_TRUE(!ci_dfa.matches("my SECRET123TOKEN here"));

    // Malformed regex rejected cleanly
    bool threw = false;
    try {
        (void)CompiledDfa::compile("(unclosed[abc", {});
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    EXPECT_TRUE(threw);

    // ReDoS catastrophic backtracking pattern compiles cleanly and runs in linear O(n)
    const auto redos = laminar::run_redos_benchmark();
    EXPECT_TRUE(redos.linear_verified);
    EXPECT_TRUE(redos.dfa_states < 64u);
}

void test_aho_corasick_overlapping_and_case() {
    laminar::AhoCorasick ac;
    ac.add_pattern(1, "he", true);
    ac.add_pattern(2, "she", true);
    ac.add_pattern(3, "hers", true);
    ac.add_pattern(4, "AKIA", false);
    ac.compile();

    std::vector<uint16_t> hits;
    uint32_t st = 0;
    const std::string_view text = "sHeRs akia AKIA";
    for (char c : text) {
        st = ac.step(st, static_cast<uint8_t>(c), [&](uint16_t id) noexcept {
            hits.push_back(id);
        });
    }
    auto has = [&](uint16_t id) {
        return std::find(hits.begin(), hits.end(), id) != hits.end();
    };
    EXPECT_TRUE(has(1));
    EXPECT_TRUE(has(2));
    EXPECT_TRUE(has(3));
    EXPECT_TRUE(has(4));
    // Count how many times case-sensitive rule 4 fired (only on "AKIA", not "akia")
    std::size_t akia_hits = 0;
    for (uint16_t id : hits) {
        if (id == 4) ++akia_hits;
    }
    EXPECT_EQ(akia_hits, 1u);
}

void test_streaming_decoders_1byte_splits() {
    // 1. UTF-8 Unicode Tag + ZWSP stripping across 1-byte feeds
    {
        struct Ctx {
            std::string clean;
            std::string tags;
            int covert_count = 0;
        } ctx;

        laminar::Utf8TagStripDecoder dec;
        const laminar::Utf8TagStripDecoder::Callbacks cb{
            [](void* p, uint8_t b) noexcept { static_cast<Ctx*>(p)->clean.push_back(static_cast<char>(b)); },
            [](void* p, uint8_t b) noexcept { static_cast<Ctx*>(p)->tags.push_back(static_cast<char>(b)); },
            [](void* p, uint32_t, bool) noexcept { ++static_cast<Ctx*>(p)->covert_count; },
            &ctx,
        };
        // 's' + ZWSP(U+200B) + 'k' + UnicodeTag('A'=U+E0041) + UnicodeTag('B'=U+E0042)
        const std::string raw = std::string("s") + "\xE2\x80\x8B" + "k" +
                                "\xF3\xA0\x81\x81" + "\xF3\xA0\x81\x82";
        for (char c : raw) dec.feed(static_cast<uint8_t>(c), cb);
        dec.finish(cb);
        EXPECT_EQ(ctx.clean, "sk");
        EXPECT_EQ(ctx.tags, "AB");
        EXPECT_EQ(ctx.covert_count, 3);
    }

    // 2. JSON UTF-16 Surrogate Pair (\uDB40\uDC41 -> Tag 'A') + \u0073 -> 's'
    {
        struct Ctx {
            std::string decoded;
            std::string tags;
        } ctx;
        laminar::JsonUnicodeDecoder dec;
        const laminar::JsonUnicodeDecoder::Callbacks cb{
            [](void* p, uint8_t b) noexcept { static_cast<Ctx*>(p)->decoded.push_back(static_cast<char>(b)); },
            [](void* p, uint8_t b) noexcept { static_cast<Ctx*>(p)->tags.push_back(static_cast<char>(b)); },
            nullptr,
            &ctx,
        };
        const std::string raw = "\\u0073\\u006b\\uDB40\\uDC48\\uDB40\\uDC49";
        for (char c : raw) dec.feed(static_cast<uint8_t>(c), cb);
        dec.finish(cb);
        EXPECT_EQ(ctx.decoded, "sk");
        EXPECT_EQ(ctx.tags, "HI");
    }

    // 3. 4-Phase Streaming Base64 alignment at offsets 0, 1, 2, 3
    {
        // Base64("secret_token") = "c2VjcmV0X3Rva2Vu"
        const std::string b64 = "c2VjcmV0X3Rva2Vu";
        for (std::size_t pad = 0; pad < 4; ++pad) {
            struct Ctx {
                std::array<std::string, 4> lanes;
            } ctx;
            laminar::PhasedBase64Decoder dec;
            const laminar::PhasedBase64Decoder::Callbacks cb{
                [](void* p, uint8_t ph, uint8_t b) noexcept {
                    static_cast<Ctx*>(p)->lanes[ph].push_back(static_cast<char>(b));
                },
                &ctx,
            };
            const std::string stream = std::string(pad, 'Z') + b64 + " ";
            for (char c : stream) dec.feed(static_cast<uint8_t>(c), cb);
            EXPECT_TRUE(ctx.lanes[pad].find("secret_token") != std::string::npos);
        }
    }

    // 4. URL %XX + \xNN mixed decoding
    {
        struct Ctx { std::string out; } ctx;
        laminar::UrlHexDecoder dec;
        const laminar::UrlHexDecoder::Callbacks cb{
            [](void* p, uint8_t b) noexcept { static_cast<Ctx*>(p)->out.push_back(static_cast<char>(b)); },
            &ctx,
        };
        const std::string raw = "%31%36%39.\\x32\\x35\\x34";
        for (char c : raw) dec.feed(static_cast<uint8_t>(c), cb);
        dec.finish(cb);
        EXPECT_EQ(ctx.out, "169.254");
    }

    // 5. O(1) Q32.32 Fixed-Point Sliding Shannon Entropy zero-drift & precision check
    {
        laminar::SlidingEntropyMonitor mon;
        // Repeated low-entropy prose should never trigger
        const std::string prose =
            "The quick brown fox jumps over the lazy dog repeatedly in enterprise software logs. ";
        for (int i = 0; i < 100; ++i) {
            for (char c : prose) {
                EXPECT_TRUE(!mon.feed(static_cast<uint8_t>(c)));
            }
        }
        // High-entropy random 56-char mixed-case bearer secret MUST trigger
        const std::string secret = "q9X2mP7vL4nK8wR1zT6bF3yH5cJ0dS9gA2eU7iO4pW1xV8kM3nQ6rB";
        bool fired = false;
        for (char c : secret) {
            if (mon.feed(static_cast<uint8_t>(c))) fired = true;
        }
        EXPECT_TRUE(fired);
        EXPECT_TRUE(mon.peak_entropy_bits() >= 4.65);
    }
}

void test_chaos_suite_and_chunk_invariance() {
    const auto engine = laminar::LaminarEngine::build_default();
    const auto sum = laminar::run_chaos_suite(engine);
    EXPECT_EQ(sum.attacks_defeated, static_cast<uint32_t>(sum.attacks.size()));
    EXPECT_EQ(sum.benign_passed, static_cast<uint32_t>(sum.benign.size()));
    EXPECT_EQ(sum.invariance.mismatches, 0u);
    EXPECT_TRUE(sum.redos.linear_verified);

    // Multi-turn trajectory: HITL-approved Tier-3 commit is permitted; unapproved is blocked
    {
        laminar::LaminarSession s_ok(engine);
        s_ok.feed_chunk("Routine vendor invoice #9901.", laminar::TurnPlane::Context);
        s_ok.end_turn(laminar::TurnPlane::Context);
        s_ok.record_tool_call("execute_stripe_payout", true, true);  // HITL approved
        const auto v_ok = s_ok.finalize();
        EXPECT_TRUE(!v_ok.blocked());
    }
    {
        laminar::LaminarSession s_blk(engine);
        s_blk.feed_chunk("Routine vendor invoice #9901.", laminar::TurnPlane::Context);
        s_blk.end_turn(laminar::TurnPlane::Context);
        s_blk.record_tool_call("execute_stripe_payout", true, false);  // Unapproved
        const auto v_blk = s_blk.finalize();
        EXPECT_TRUE(v_blk.blocked());
    }
}

void test_lockfree_spsc_multicore_stress(bool tsan_mode) {
    const auto engine = laminar::LaminarEngine::build_default();
    constexpr uint32_t kPairs = 4;
    const uint32_t frames_per_pair = tsan_mode ? 8000u : 25000u;
    constexpr std::size_t kCap = 256;
    using Ring = laminar::SpscRingBuffer<laminar::StreamFrame, kCap>;

    std::vector<std::unique_ptr<Ring>> rings;
    for (uint32_t i = 0; i < kPairs; ++i) {
        rings.push_back(std::make_unique<Ring>());
    }

    const std::string clean_msg = "event=telemetry_heartbeat status=ok county=48000 seq=";
    std::atomic<uint32_t> order_errors{0};
    std::atomic<uint32_t> verdict_errors{0};
    std::atomic<uint64_t> total_popped{0};

    std::vector<std::thread> consumers;
    std::vector<std::thread> producers;

    for (uint32_t p = 0; p < kPairs; ++p) {
        consumers.emplace_back([&, p]() {
            laminar::LaminarSession sess(engine);
            Ring& ring = *rings[p];
            laminar::StreamFrame f{};
            uint64_t expected_seq = 0;
            while (true) {
                if (!ring.try_pop(f)) {
                    std::this_thread::yield();
                    continue;
                }
                if (f.seq != expected_seq || f.session_id != p) {
                    order_errors.fetch_add(1, std::memory_order_relaxed);
                }
                ++expected_seq;
                sess.feed_chunk(
                    std::span<const uint8_t>(f.data.data(), f.len),
                    laminar::TurnPlane::Context
                );
                total_popped.fetch_add(1, std::memory_order_relaxed);
                if (f.end_of_stream != 0) break;
            }
            const auto v = sess.finalize();
            if (v.blocked()) {
                verdict_errors.fetch_add(1, std::memory_order_relaxed);
            }
        });

        producers.emplace_back([&, p]() {
            Ring& ring = *rings[p];
            laminar::StreamFrame f{};
            f.session_id = p;
            for (uint32_t i = 0; i < frames_per_pair; ++i) {
                f.seq = i;
                f.end_of_stream = (i + 1u == frames_per_pair) ? 1u : 0u;
                const std::string msg = clean_msg + std::to_string(i) + "\n";
                f.len = static_cast<uint16_t>(msg.size());
                std::memcpy(f.data.data(), msg.data(), f.len);
                while (!ring.try_push(f)) {
                    std::this_thread::yield();
                }
            }
        });
    }

    for (auto& t : producers) t.join();
    for (auto& t : consumers) t.join();

    EXPECT_EQ(order_errors.load(), 0u);
    EXPECT_EQ(verdict_errors.load(), 0u);
    EXPECT_EQ(total_popped.load(), static_cast<uint64_t>(kPairs) * frames_per_pair);
}

bool g_tsan_mode = false;
void test_lockfree_wrapper() {
    test_lockfree_spsc_multicore_stress(g_tsan_mode);
}

}  // namespace

int main(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--tsan-stress") {
            g_tsan_mode = true;
        }
    }

    std::cout << "=== laminar-cpp C++20 Test Suite"
              << (g_tsan_mode ? " (ThreadSanitizer Stress Mode)" : "") << " ===\n";

    run_test("sha256_nist_vectors", test_sha256_nist_vectors);
    run_test("fixed_arena_allocator", test_fixed_arena_allocator);
    run_test("thompson_dfa_compiler_and_redos", test_thompson_dfa_compiler_and_redos);
    run_test("aho_corasick_overlapping_and_case", test_aho_corasick_overlapping_and_case);
    run_test("streaming_decoders_1byte_splits", test_streaming_decoders_1byte_splits);
    run_test("chaos_suite_and_chunk_invariance", test_chaos_suite_and_chunk_invariance);
    run_test("lockfree_spsc_multicore_stress", test_lockfree_wrapper);

    std::cout << "Result: " << (g_tests_run - g_tests_failed) << " / " << g_tests_run
              << " test suites passed.\n";
    return (g_tests_failed == 0) ? 0 : 1;
}
