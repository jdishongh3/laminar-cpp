#include "laminar_ac.hpp"

#include <algorithm>
#include <queue>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace laminar {

namespace {

constexpr uint8_t ascii_lower(uint8_t c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c - 'A' + 'a') : c;
}

struct RawAcNode {
    std::array<uint32_t, 256> next{};
    std::vector<uint16_t> out;
};

// Build an exact tree-based Aho-Corasick complete DFA.
// When fold_ascii is true, patterns are inserted over ASCII-lowercased bytes and uppercase
// transitions mirror lowercase transitions, guaranteeing exactness in O(sum |pattern|).
std::vector<RawAcNode> build_raw_ac(
    const std::vector<AhoCorasick::PatternMeta>& pats,
    bool fold_ascii
) {
    struct TrieBuildNode {
        std::array<int32_t, 256> next{};
        uint32_t fail = 0;
        std::vector<uint16_t> out;

        TrieBuildNode() { next.fill(-1); }
    };

    std::vector<TrieBuildNode> trie(1);
    for (const auto& pm : pats) {
        uint32_t cur = 0;
        for (char ch : pm.pattern) {
            uint8_t b = static_cast<uint8_t>(ch);
            if (fold_ascii) {
                b = ascii_lower(b);
            }
            if (trie[cur].next[b] == -1) {
                const int32_t nid = static_cast<int32_t>(trie.size());
                trie.emplace_back();
                trie[cur].next[b] = nid;
            }
            cur = static_cast<uint32_t>(trie[cur].next[b]);
        }
        trie[cur].out.push_back(pm.rule_id);
    }

    std::queue<uint32_t> q;
    for (std::size_t c = 0; c < 256; ++c) {
        if (trie[0].next[c] != -1) {
            const uint32_t nxt = static_cast<uint32_t>(trie[0].next[c]);
            trie[nxt].fail = 0;
            q.push(nxt);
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
                trie[v].fail = static_cast<uint32_t>(trie[trie[u].fail].next[c]);
                const auto& fail_out = trie[trie[v].fail].out;
                trie[v].out.insert(trie[v].out.end(), fail_out.begin(), fail_out.end());
                q.push(v);
            } else {
                trie[u].next[c] = trie[trie[u].fail].next[c];
            }
        }
    }

    std::vector<RawAcNode> nodes(trie.size());
    for (std::size_t i = 0; i < trie.size(); ++i) {
        for (std::size_t c = 0; c < 256; ++c) {
            nodes[i].next[c] = static_cast<uint32_t>(trie[i].next[c]);
        }
        if (fold_ascii) {
            for (uint8_t uc = 'A'; uc <= 'Z'; ++uc) {
                nodes[i].next[uc] = nodes[i].next[ascii_lower(uc)];
            }
        }
        auto& out = trie[i].out;
        if (!out.empty()) {
            std::sort(out.begin(), out.end());
            out.erase(std::unique(out.begin(), out.end()), out.end());
            nodes[i].out = std::move(out);
        }
    }
    return nodes;
}

// Compute the exact reachable product DFA of an independent case-insensitive AC DFA and a
// case-sensitive AC DFA so mixed-case pattern sets never alias failure links or outputs.
std::vector<RawAcNode> build_product_ac(
    const std::vector<RawAcNode>& ac_ci,
    const std::vector<RawAcNode>& ac_cs
) {
    constexpr std::size_t kMaxProductStates = 131072u;

    auto merge_out = [](const std::vector<uint16_t>& a, const std::vector<uint16_t>& b) {
        std::vector<uint16_t> out;
        out.reserve(a.size() + b.size());
        out.insert(out.end(), a.begin(), a.end());
        out.insert(out.end(), b.begin(), b.end());
        if (!out.empty()) {
            std::sort(out.begin(), out.end());
            out.erase(std::unique(out.begin(), out.end()), out.end());
        }
        return out;
    };

    std::unordered_map<uint64_t, uint32_t> state_map;
    std::vector<std::pair<uint32_t, uint32_t>> pairs;
    std::vector<RawAcNode> prod;
    std::queue<uint32_t> q;

    state_map.emplace(uint64_t{0}, uint32_t{0});
    pairs.emplace_back(0u, 0u);
    prod.emplace_back();
    prod[0].out = merge_out(ac_ci[0].out, ac_cs[0].out);
    q.push(0u);

    while (!q.empty()) {
        const uint32_t uid = q.front();
        q.pop();
        const auto [s_ci, s_cs] = pairs[uid];

        for (std::size_t c = 0; c < 256; ++c) {
            const uint32_t n_ci = ac_ci[s_ci].next[c];
            const uint32_t n_cs = ac_cs[s_cs].next[c];
            const uint64_t key = (static_cast<uint64_t>(n_ci) << 32u) | static_cast<uint64_t>(n_cs);

            auto it = state_map.find(key);
            uint32_t nid = 0;
            if (it != state_map.end()) {
                nid = it->second;
            } else {
                if (prod.size() >= kMaxProductStates) {
                    throw std::length_error(
                        "Aho-Corasick mixed-case product state budget exceeded"
                    );
                }
                nid = static_cast<uint32_t>(prod.size());
                state_map.emplace(key, nid);
                pairs.emplace_back(n_ci, n_cs);
                prod.emplace_back();
                prod[nid].out = merge_out(ac_ci[n_ci].out, ac_cs[n_cs].out);
                q.push(nid);
            }
            prod[uid].next[c] = nid;
        }
    }
    return prod;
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
    std::vector<PatternMeta> ci_patterns;
    std::vector<PatternMeta> cs_patterns;
    for (const auto& pm : patterns_) {
        if (pm.case_insensitive) {
            ci_patterns.push_back(pm);
        } else {
            cs_patterns.push_back(pm);
        }
    }

    std::vector<RawAcNode> built;
    if (ci_patterns.empty() && cs_patterns.empty()) {
        built.emplace_back();
        built[0].next.fill(0u);
    } else if (cs_patterns.empty()) {
        built = build_raw_ac(ci_patterns, true);
    } else if (ci_patterns.empty()) {
        built = build_raw_ac(cs_patterns, false);
    } else {
        const auto ac_ci = build_raw_ac(ci_patterns, true);
        const auto ac_cs = build_raw_ac(cs_patterns, false);
        built = build_product_ac(ac_ci, ac_cs);
    }

    // Flatten into cache-aligned compact DFA transition table + L1-hot output bitmap
    nodes16_.clear();
    nodes32_.clear();
    has_output_.clear();
    out_spans_.clear();
    outputs_.clear();

    state_count_ = built.size();
    use_compact_ = (state_count_ <= 65535u);
    has_output_.assign(state_count_, 0u);
    out_spans_.resize(state_count_);

    if (use_compact_) {
        nodes16_.resize(state_count_);
    } else {
        nodes32_.resize(state_count_);
    }

    for (std::size_t i = 0; i < state_count_; ++i) {
        if (use_compact_) {
            for (std::size_t c = 0; c < 256; ++c) {
                nodes16_[i].next[c] = static_cast<uint16_t>(built[i].next[c]);
            }
        } else {
            nodes32_[i].next = built[i].next;
        }
        const auto& out = built[i].out;
        if (!out.empty()) {
            has_output_[i] = 1u;
            out_spans_[i] = OutSpan{
                static_cast<uint32_t>(outputs_.size()),
                static_cast<uint32_t>(out.size()),
            };
            outputs_.insert(outputs_.end(), out.begin(), out.end());
        }
    }

    compiled_ = true;
}

}  // namespace laminar
