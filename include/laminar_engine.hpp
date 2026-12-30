#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "laminar_ac.hpp"
#include "laminar_decoders.hpp"
#include "laminar_dfa.hpp"
#include "laminar_types.hpp"

namespace laminar {

struct RuleDescriptor {
    uint16_t id = 0;
    std::string name;
    std::string category;
    Severity severity = Severity::High;
    Action action = Action::Block;
    bool is_dfa = false;
    bool is_literal = false;
};

// Immutable compiled rule engine shared lock-free across arbitrary concurrent sessions & CPU cores.
class LaminarEngine {
public:
    LaminarEngine() = default;

    // Build default enterprise AI/MCP/Cloud streaming security rulebook.
    [[nodiscard]] static LaminarEngine build_default();

    uint16_t add_literal_rule(
        std::string_view name,
        std::string_view category,
        std::string_view literal_pattern,
        Severity severity = Severity::High,
        Action action = Action::Block,
        bool case_insensitive = true
    );

    uint16_t add_dfa_rule(
        std::string_view name,
        std::string_view category,
        std::string_view regex_pattern,
        Severity severity = Severity::High,
        Action action = Action::Block,
        bool case_insensitive = true
    );

    // Register a synthetic / built-in event rule (unicode tags, BiDi, entropy, trajectory drift).
    uint16_t register_builtin_rule(
        std::string_view name,
        std::string_view category,
        Severity severity = Severity::High,
        Action action = Action::Block
    );

    void finalize();

    [[nodiscard]] bool finalized() const noexcept { return finalized_; }
    [[nodiscard]] const AhoCorasick& ac() const noexcept { return ac_; }
    [[nodiscard]] const std::vector<CompiledDfa>& dfas() const noexcept { return dfas_; }
    [[nodiscard]] const std::vector<uint16_t>& dfa_rule_ids() const noexcept { return dfa_rule_ids_; }
    [[nodiscard]] const RuleDescriptor& rule(uint16_t id) const { return rules_.at(id); }
    [[nodiscard]] std::size_t rule_count() const noexcept { return rules_.size(); }

    [[nodiscard]] uint16_t rule_id_unicode_tag() const noexcept { return rid_unicode_tag_; }
    [[nodiscard]] uint16_t rule_id_bidi_zw() const noexcept { return rid_bidi_zw_; }
    [[nodiscard]] uint16_t rule_id_entropy() const noexcept { return rid_entropy_; }
    [[nodiscard]] uint16_t rule_id_trajectory() const noexcept { return rid_trajectory_; }

    // Flat multi-DFA hot-path acceleration accessors (populated by finalize()).
    [[nodiscard]] uint32_t dfa_start_leave_mask(uint8_t byte) const noexcept {
        return dfa_start_leave_mask_[byte];
    }
    [[nodiscard]] const uint16_t* flat_dfa_next_data() const noexcept {
        return flat_dfa_next_.data();
    }
    [[nodiscard]] const uint8_t* flat_dfa_accept_data() const noexcept {
        return flat_dfa_accept_.data();
    }
    [[nodiscard]] const uint32_t* dfa_base_offsets() const noexcept {
        return dfa_base_offset_.data();
    }
    [[nodiscard]] const uint16_t* dfa_start_states() const noexcept {
        return dfa_start_state_.data();
    }

    // Convenience monolithic inspection helper.
    [[nodiscard]] SessionVerdict inspect_all(
        std::span<const uint8_t> data,
        TurnPlane plane = TurnPlane::Context
    ) const;

    [[nodiscard]] SessionVerdict inspect_all(
        std::string_view text,
        TurnPlane plane = TurnPlane::Context
    ) const;

private:
    static constexpr std::size_t kMaxInlineDfas = 26;

    std::vector<RuleDescriptor> rules_;
    AhoCorasick ac_;
    std::vector<CompiledDfa> dfas_;
    std::vector<uint16_t> dfa_rule_ids_;
    std::vector<uint16_t> flat_dfa_next_;
    std::vector<uint8_t> flat_dfa_accept_;
    std::array<uint32_t, kMaxInlineDfas> dfa_base_offset_{};
    std::array<uint16_t, kMaxInlineDfas> dfa_start_state_{};
    std::array<uint32_t, 256> dfa_start_leave_mask_{};
    uint16_t rid_unicode_tag_ = 0xFFFF;
    uint16_t rid_bidi_zw_ = 0xFFFF;
    uint16_t rid_entropy_ = 0xFFFF;
    uint16_t rid_trajectory_ = 0xFFFF;
    bool finalized_ = false;
};

// Stateful per-connection / per-agent-session streaming inspector.
// Runs all 5 parallel finite-state decoder lanes + Aho-Corasick + all compiled DFAs + O(1)
// sliding Shannon entropy + multi-turn Context->Execution trajectory taint + SHA-256 receipt chain.
class LaminarSession {
public:
    static constexpr std::size_t kScannerLaneCount = 9;  // LaneId 0..8
    static constexpr std::size_t kInlineDfaCap = 26;

    explicit LaminarSession(const LaminarEngine& engine);

    void reset();

    // Feed an arbitrary chunk (1 byte to 64 KiB) belonging to a conversation turn / plane.
    void feed_chunk(std::span<const uint8_t> chunk, TurnPlane plane = TurnPlane::Context);
    void feed_chunk(std::string_view chunk, TurnPlane plane = TurnPlane::Context);

    // Mark turn boundary (increments turn_index and updates trajectory taint tracking).
    void end_turn(TurnPlane plane = TurnPlane::Context);

    // Record a proposed Execution Plane tool call; blocks if session Context Plane is tainted
    // and the call attempts an irreversible Tier-3 commit without out-of-band approval.
    void record_tool_call(
        std::string_view tool_name,
        bool irreversible_tier3,
        bool hitl_approved = false
    );

    // Flush end-of-stream partial escape sequences and seal the SHA-256 forensic audit receipt.
    [[nodiscard]] SessionVerdict finalize();

    [[nodiscard]] Action current_action() const noexcept { return action_; }
    [[nodiscard]] bool context_tainted() const noexcept { return context_tainted_; }

private:
    // Hot-path flat automaton state per lane (exact 64-byte cache line for O(1) copy-on-divergence).
    struct alignas(kCacheLineSize) LaneScanner {
        uint32_t ac_state = 0;
        uint32_t dfa_matched_mask = 0;
        uint32_t dfa_active_mask = 0;
        std::array<uint16_t, kInlineDfaCap> dfa_states{};
    };
    static_assert(sizeof(LaneScanner) == kCacheLineSize, "LaneScanner must fit in one 64-byte cache line");

    void feed_lane_byte(LaneId lane, uint8_t byte) noexcept;
    void diverge_lane_from_raw(LaneId lane) noexcept;
    void record_match(uint16_t rule_id, LaneId lane) noexcept;
    void on_covert_codepoint(uint32_t cp, bool is_tag, LaneId source_lane) noexcept;

    // Static trampolines for zero-overhead C-style decoder callbacks
    static void cb_utf8_clean(void* ctx, uint8_t b) noexcept;
    static void cb_utf8_tag(void* ctx, uint8_t b) noexcept;
    static void cb_utf8_covert(void* ctx, uint32_t cp, bool is_tag) noexcept;
    static void cb_json_decoded(void* ctx, uint8_t b) noexcept;
    static void cb_json_tag(void* ctx, uint8_t b) noexcept;
    static void cb_json_covert(void* ctx, uint32_t cp, bool is_tag) noexcept;
    static void cb_b64_phase(void* ctx, uint8_t phase, uint8_t b) noexcept;
    static void cb_url_hex(void* ctx, uint8_t b) noexcept;

    const LaminarEngine& engine_;
    std::size_t dfa_count_ = 0;
    std::array<LaneScanner, kScannerLaneCount> lanes_{};
    bool utf8_diverged_ = false;
    bool json_diverged_ = false;
    bool url_diverged_ = false;
    Utf8TagStripDecoder utf8_decoder_{};
    JsonUnicodeDecoder json_decoder_{};
    PhasedBase64Decoder b64_decoder_{};
    UrlHexDecoder url_hex_decoder_{};
    SlidingEntropyMonitor entropy_monitor_{};
    Sha256 stream_hasher_{};

    // Deduplication bitset: (rule_id, lane) emitted once per session for deterministic output
    std::vector<uint16_t> rule_lane_seen_mask_;
    std::vector<RuleMatch> matches_;

    Action action_ = Action::Allow;
    uint64_t bytes_inspected_ = 0;
    uint64_t chunks_inspected_ = 0;
    uint32_t turn_index_ = 0;
    bool context_tainted_ = false;
    bool covert_unicode_seen_ = false;
    bool finalized_ = false;
    std::array<uint8_t, 32> audit_chain_{};
};

}  // namespace laminar
