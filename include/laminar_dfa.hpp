#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "laminar_types.hpp"

namespace laminar {

// Linear-Time (O(n) guaranteed, zero-backtracking) Thompson NFA -> Subset-Constructed Flat DFA.
// Supports literals, '.', character classes '[a-z0-9_-]', negated classes '[^...]',
// escapes ('\d', '\w', '\s', '\.', etc.), alternation '|', grouping '(...)',
// quantifiers '*', '+', '?', '{m}', '{m,n}', '{m,}', and case-insensitive search mode.
// Every compiled DFA performs an unanchored substring match in strictly 1 table lookup per byte
// (O(n) worst-case, mathematically immune to ReDoS catastrophic backtracking).

struct DfaCompileOptions {
    bool case_insensitive = false;
    bool unanchored = true;
    uint32_t max_dfa_states = 4096;
};

struct alignas(kCacheLineSize) DfaStateRow {
    std::array<uint16_t, 256> next{};
    uint8_t accepting = 0;
    uint8_t padding_[63]{};
};

class CompiledDfa {
public:
    static constexpr uint16_t kDeadState = 0xFFFF;

    CompiledDfa() = default;

    // Compile a regex pattern into a flat cache-aligned DFA. Throws std::invalid_argument on
    // malformed syntax or state explosion beyond options.max_dfa_states.
    [[nodiscard]] static CompiledDfa compile(
        std::string_view pattern,
        DfaCompileOptions options = {}
    );

    [[nodiscard]] uint16_t start_state() const noexcept { return start_state_; }
    [[nodiscard]] std::size_t state_count() const noexcept { return rows_.size(); }
    [[nodiscard]] std::size_t nfa_state_count() const noexcept { return nfa_states_; }
    [[nodiscard]] std::string_view pattern() const noexcept { return pattern_; }
    [[nodiscard]] bool valid() const noexcept { return !rows_.empty(); }

    // Hot-path single-byte transition (O(1), noexcept, zero allocations).
    [[nodiscard]] inline uint16_t step(uint16_t state, uint8_t byte) const noexcept {
        if (state >= rows_.size()) {
            return kDeadState;
        }
        return rows_[state].next[byte];
    }

    [[nodiscard]] inline bool is_accepting(uint16_t state) const noexcept {
        return state < accepting_.size() && accepting_[state] != 0;
    }

    // Convenience monolithic scan returning true on first match.
    [[nodiscard]] bool matches(std::span<const uint8_t> data) const noexcept;
    [[nodiscard]] bool matches(std::string_view text) const noexcept;

private:
    std::string pattern_;
    uint16_t start_state_ = 0;
    std::size_t nfa_states_ = 0;
    bool unanchored_ = true;
    std::vector<DfaStateRow> rows_;
    std::vector<uint8_t> accepting_;
};

// Lightweight O(1)-state streaming cursor over a CompiledDfa (zero heap allocations).
class DfaCursor {
public:
    explicit DfaCursor(const CompiledDfa* dfa = nullptr) noexcept : dfa_(dfa) { reset(); }

    void bind(const CompiledDfa* dfa) noexcept {
        dfa_ = dfa;
        reset();
    }

    void reset() noexcept {
        state_ = dfa_ ? dfa_->start_state() : CompiledDfa::kDeadState;
        matched_ = dfa_ ? dfa_->is_accepting(state_) : false;
        first_match_offset_ = 0;
        bytes_seen_ = 0;
    }

    [[nodiscard]] inline bool feed_byte(uint8_t byte) noexcept {
        ++bytes_seen_;
        if (!dfa_ || state_ == CompiledDfa::kDeadState) {
            return false;
        }
        state_ = dfa_->step(state_, byte);
        if (dfa_->is_accepting(state_)) {
            if (!matched_) {
                matched_ = true;
                first_match_offset_ = bytes_seen_;
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] bool matched() const noexcept { return matched_; }
    [[nodiscard]] uint16_t current_state() const noexcept { return state_; }
    [[nodiscard]] uint64_t first_match_offset() const noexcept { return first_match_offset_; }

private:
    const CompiledDfa* dfa_ = nullptr;
    uint16_t state_ = CompiledDfa::kDeadState;
    bool matched_ = false;
    uint64_t first_match_offset_ = 0;
    uint64_t bytes_seen_ = 0;
};

}  // namespace laminar
