#include "laminar_ac.hpp"

#include <algorithm>
#include <cctype>
#include <queue>
#include <stdexcept>

namespace laminar {

namespace {

constexpr uint8_t ascii_lower(uint8_t c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c - 'A' + 'a') : c;
}

constexpr uint8_t ascii_upper(uint8_t c) noexcept {
    return (c >= 'a' && c <= 'z') ? static_cast<uint8_t>(c - 'a' + 'A') : c;
}

}  // namespace

void AhoCorasick::add_pattern(
    uint16_t rule_id,
    std::string_view pattern,
    bool case_insensitive
) {
    if (pattern.empty()) {
        throw std::invalid_argument("Aho-Corasick pattern cannot be empty");
    }
    patterns_.push_back(PatternMeta{rule_id, std::string(pattern), case_insensitive});
    compiled_ = false;
}

void AhoCorasick::compile() {
    struct TrieBuildNode {
        std::array<int32_t, 256> next{};
        uint32_t fail = 0;
        std::vector<uint16_t> out;

        TrieBuildNode() { next.fill(-1); }
    };

    std::vector<TrieBuildNode> trie(1);

    // Insert all patterns into trie. For case-insensitive ASCII patterns, normalize both cases
    // into shared lowercase trie edges and mirror uppercase edges during DFA completion so
    // the trie stays compact with zero exponential branching on mixed-case patterns!
    // (Wait: if a pattern is case-sensitive, keep exact case. To support mixed case-sensitive
    //  and case-insensitive patterns cleanly without branching blowup, mirror ASCII case at
    //  each edge only when the character is an ASCII letter in a CI pattern by linking both
    //  upper and lower to the SAME child node!)
    for (const auto& pm : patterns_) {
        std::vector<uint32_t> frontier = {0};
        for (char ch : pm.pattern) {
            const uint8_t b = static_cast<uint8_t>(ch);
            const uint8_t lo = ascii_lower(b);
            const uint8_t hi = ascii_upper(b);
            const bool split_case = pm.case_insensitive && (lo != hi);

            std::vector<uint32_t> next_frontier;
            for (uint32_t u : frontier) {
                if (!split_case) {
                    if (trie[u].next[b] == -1) {
                        const int32_t nid = static_cast<int32_t>(trie.size());
                        trie.emplace_back();
                        trie[u].next[b] = nid;
                    }
                    next_frontier.push_back(static_cast<uint32_t>(trie[u].next[b]));
                } else {
                    const int32_t e_lo = trie[u].next[lo];
                    const int32_t e_hi = trie[u].next[hi];
                    if (e_lo == -1 && e_hi == -1) {
                        const int32_t nid = static_cast<int32_t>(trie.size());
                        trie.emplace_back();
                        trie[u].next[lo] = nid;
                        trie[u].next[hi] = nid;
                        next_frontier.push_back(static_cast<uint32_t>(nid));
                    } else if (e_lo == e_hi) {
                        next_frontier.push_back(static_cast<uint32_t>(e_lo));
                    } else {
                        if (e_lo == -1) {
                            const int32_t nid = static_cast<int32_t>(trie.size());
                            trie.emplace_back();
                            trie[u].next[lo] = nid;
                        }
                        if (e_hi == -1) {
                            const int32_t nid = static_cast<int32_t>(trie.size());
                            trie.emplace_back();
                            trie[u].next[hi] = nid;
                        }
                        next_frontier.push_back(static_cast<uint32_t>(trie[u].next[lo]));
                        next_frontier.push_back(static_cast<uint32_t>(trie[u].next[hi]));
                    }
                }
            }
            std::sort(next_frontier.begin(), next_frontier.end());
            next_frontier.erase(
                std::unique(next_frontier.begin(), next_frontier.end()), next_frontier.end()
            );
            frontier = std::move(next_frontier);
        }
        for (uint32_t u : frontier) {
            trie[u].out.push_back(pm.rule_id);
        }
    }

    // BFS failure-link & complete DFA transition table construction
    std::queue<uint32_t> q;
    std::vector<uint8_t> queued(trie.size(), 0);
    queued[0] = 1;
    for (std::size_t c = 0; c < 256; ++c) {
        if (trie[0].next[c] != -1) {
            const uint32_t nxt = static_cast<uint32_t>(trie[0].next[c]);
            trie[nxt].fail = 0;
            if (!queued[nxt]) {
                queued[nxt] = 1;
                q.push(nxt);
            }
        } else {
            trie[0].next[c] = 0;
        }
    }

    while (!q.empty()) {
        const uint32_t u = q.front();
        q.pop();
        for (std::size_t c = 0; c < 256; ++c) {
            const int32_t v_raw = trie[u].next[c];
            if (v_raw != -1) {
                const uint32_t v = static_cast<uint32_t>(v_raw);
                if (!queued[v]) {
                    queued[v] = 1;
                    trie[v].fail = static_cast<uint32_t>(trie[trie[u].fail].next[c]);
                    // Merge dictionary suffix outputs
                    const auto& fail_out = trie[trie[v].fail].out;
                    trie[v].out.insert(trie[v].out.end(), fail_out.begin(), fail_out.end());
                    q.push(v);
                }
            } else {
                trie[u].next[c] = trie[trie[u].fail].next[c];
            }
        }
    }

    // Flatten into cache-aligned DFA nodes & contiguous output rule array
    nodes_.clear();
    outputs_.clear();
    nodes_.resize(trie.size());

    for (std::size_t i = 0; i < trie.size(); ++i) {
        Node& dst = nodes_[i];
        dst.fail = trie[i].fail;
        for (std::size_t c = 0; c < 256; ++c) {
            dst.next[c] = static_cast<uint32_t>(trie[i].next[c]);
        }
        auto& out = trie[i].out;
        if (!out.empty()) {
            std::sort(out.begin(), out.end());
            out.erase(std::unique(out.begin(), out.end()), out.end());
            dst.out_offset = static_cast<uint32_t>(outputs_.size());
            dst.out_count = static_cast<uint32_t>(out.size());
            outputs_.insert(outputs_.end(), out.begin(), out.end());
        }
    }

    compiled_ = true;
}

}  // namespace laminar
