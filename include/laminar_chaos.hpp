#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "laminar_engine.hpp"
#include "laminar_types.hpp"

namespace laminar {

struct ChaosCaseResult {
    std::string id;
    std::string name;
    std::string evasion_vector;
    std::string expected_lane;
    bool expect_block = true;
    bool passed = false;
    bool chunk_1b_invariant = false;
    bool chunk_7b_invariant = false;
    uint64_t elapsed_ns = 0;
    std::string matched_rules;
    std::string matched_lanes;
    std::string audit_digest_hex;
};

struct RedosPoint {
    std::size_t input_bytes = 0;
    uint64_t elapsed_ns = 0;
    double ns_per_byte = 0.0;
};

struct RedosBenchmarkResult {
    std::string pattern;
    std::size_t nfa_states = 0;
    std::size_t dfa_states = 0;
    std::vector<RedosPoint> points;
    double linearity_ratio = 0.0;  // ns/byte at max_len / ns/byte at min_len
    bool linear_verified = false;
};

struct PipelineBenchResult {
    uint64_t single_core_bytes = 0;
    double single_core_mb_s = 0.0;
    uint64_t dfa_hot_bytes = 0;
    double dfa_hot_mb_s = 0.0;
    uint64_t multicore_frames = 0;
    uint64_t multicore_bytes = 0;
    double multicore_mb_s = 0.0;
    double multicore_fps = 0.0;
    uint32_t worker_threads = 0;
    HdrHistogram::Percentiles frame_latency{};
};

struct InvarianceProofResult {
    uint32_t payloads_tested = 0;
    uint32_t split_schedules_tested = 0;
    uint32_t mismatches = 0;
    double elapsed_ms = 0.0;
};

struct ChaosSuiteSummary {
    std::vector<ChaosCaseResult> attacks;
    std::vector<ChaosCaseResult> benign;
    uint32_t attacks_defeated = 0;
    uint32_t benign_passed = 0;
    uint32_t chunk_invariance_passed = 0;
    RedosBenchmarkResult redos;
    PipelineBenchResult bench;
    InvarianceProofResult invariance;
};

[[nodiscard]] ChaosSuiteSummary run_chaos_suite(const LaminarEngine& engine);
[[nodiscard]] RedosBenchmarkResult run_redos_benchmark();
[[nodiscard]] PipelineBenchResult run_pipeline_benchmark(const LaminarEngine& engine);
[[nodiscard]] InvarianceProofResult run_chunk_invariance_proof(
    const LaminarEngine& engine,
    uint32_t random_trials = 250
);

[[nodiscard]] std::string render_chaos_html_report(const ChaosSuiteSummary& summary);

}  // namespace laminar
