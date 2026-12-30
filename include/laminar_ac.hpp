#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "laminar_types.hpp"

namespace laminar {

// Cache-aligned Aho-Corasick multi-pattern streaming automaton with full goto/failure/dict links.
// Compiles arbitrary literal signatures (optional ASCII case-insensitivity) into a flat
// single-lookup-per-byte DFA table: O(n + matches) with zero heap allocations on the hot path.
class AhoCorasick {
public:
    struct PatternMeta {
        uint16_t rule_id = 0;
        std::string pattern;
        bool case_insensitive = true;
    };

    AhoCorasick() = default;

    void add_pattern(uint16_t rule_id, std::string_view pattern, bool case_insensitive = true);
    void compile();

    [[nodiscard]] bool compiled() const noexcept { return compiled_; }
    [[nodiscard]] std::size_t state_count() const noexcept { return state_count_; }
    [[nodiscard]] std::size_t pattern_count() const noexcept { return patterns_.size(); }

    // Advance one byte and invoke callback(uint16_t rule_id) for every matched rule at this byte.
    template <typename MatchFn>
    inline uint32_t step(uint32_t state, uint8_t byte, MatchFn&& on_match) const noexcept {
        if (!compiled_ || state >= state_count_) {
            return 0;
        }
        const uint32_t next = use_compact_
            ? static_cast<uint32_t>(nodes16_[state].next[byte])
            : nodes32_[state].next[byte];
        if (has_output_[next] != 0) [[unlikely]] {
            const OutSpan sp = out_spans_[next];
            const uint32_t end = sp.offset + sp.count;
            for (uint32_t i = sp.offset; i < end; ++i) {
                on_match(outputs_[i]);
            }
        }
        return next;
    }

private:
    struct alignas(kCacheLineSize) Node16 {
        std::array<uint16_t, 256> next{};
    };

    struct alignas(kCacheLineSize) Node32 {
        std::array<uint32_t, 256> next{};
    };

    struct OutSpan {
        uint32_t offset = 0;
        uint32_t count = 0;
    };

    std::vector<PatternMeta> patterns_;
    std::vector<Node16> nodes16_;
    std::vector<Node32> nodes32_;
    std::vector<uint8_t> has_output_;
    std::vector<OutSpan> out_spans_;
    std::vector<uint16_t> outputs_;
    std::size_t state_count_ = 0;
    bool use_compact_ = true;
    bool compiled_ = false;
};

}  // namespace laminar
