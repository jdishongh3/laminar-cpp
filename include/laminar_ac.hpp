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
    [[nodiscard]] std::size_t state_count() const noexcept { return nodes_.size(); }
    [[nodiscard]] std::size_t pattern_count() const noexcept { return patterns_.size(); }

    // Advance one byte and invoke callback(uint16_t rule_id) for every matched rule at this byte.
    template <typename MatchFn>
    inline uint32_t step(uint32_t state, uint8_t byte, MatchFn&& on_match) const noexcept {
        if (!compiled_ || nodes_.empty()) {
            return 0;
        }
        const uint32_t next = nodes_[state].next[byte];
        const Node& target = nodes_[next];
        if (target.out_count != 0) {
            const uint32_t end = target.out_offset + target.out_count;
            for (uint32_t i = target.out_offset; i < end; ++i) {
                on_match(outputs_[i]);
            }
        }
        return next;
    }

private:
    struct alignas(kCacheLineSize) Node {
        std::array<uint32_t, 256> next{};
        uint32_t fail = 0;
        uint32_t out_offset = 0;
        uint32_t out_count = 0;
    };

    std::vector<PatternMeta> patterns_;
    std::vector<Node> nodes_;
    std::vector<uint16_t> outputs_;
    bool compiled_ = false;
};

}  // namespace laminar
