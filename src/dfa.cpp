#include "laminar_dfa.hpp"

#include <algorithm>
#include <cctype>
#include <map>
#include <memory>
#include <queue>
#include <stdexcept>
#include <unordered_map>

namespace laminar {

namespace {

// 256-bit byte-class bitmap for O(1) character class matching.
struct ByteClass {
    std::array<uint64_t, 4> bits{};

    constexpr void set(uint8_t b) noexcept {
        bits[b >> 6u] |= (uint64_t{1} << (b & 63u));
    }
    [[nodiscard]] constexpr bool test(uint8_t b) const noexcept {
        return (bits[b >> 6u] & (uint64_t{1} << (b & 63u))) != 0;
    }
    constexpr void set_range(uint8_t lo, uint8_t hi) noexcept {
        for (uint32_t c = lo; c <= hi; ++c) {
            set(static_cast<uint8_t>(c));
        }
    }
    constexpr void set_all() noexcept {
        bits = {~uint64_t{0}, ~uint64_t{0}, ~uint64_t{0}, ~uint64_t{0}};
    }
    constexpr void invert() noexcept {
        for (uint64_t& w : bits) {
            w = ~w;
        }
    }
    constexpr void fold_ascii_case() noexcept {
        for (uint8_t c = 'a'; c <= 'z'; ++c) {
            const uint8_t u = static_cast<uint8_t>(c - 'a' + 'A');
            if (test(c) || test(u)) {
                set(c);
                set(u);
            }
        }
    }
    constexpr void merge(const ByteClass& other) noexcept {
        for (std::size_t i = 0; i < 4; ++i) {
            bits[i] |= other.bits[i];
        }
    }
};

struct AstNode {
    enum class Kind : uint8_t {
        Empty,
        Class,
        Concat,
        Alt,
        Repeat,
    };

    Kind kind = Kind::Empty;
    ByteClass bclass{};
    std::vector<std::unique_ptr<AstNode>> children;
    uint32_t min_rep = 0;
    uint32_t max_rep = 0;  // 0xFFFFFFFF means unbounded
};

ByteClass make_escape_class(char esc) {
    ByteClass bc{};
    switch (esc) {
        case 'd':
            bc.set_range('0', '9');
            return bc;
        case 'D':
            bc.set_range('0', '9');
            bc.invert();
            return bc;
        case 'w':
            bc.set_range('0', '9');
            bc.set_range('A', 'Z');
            bc.set_range('a', 'z');
            bc.set('_');
            return bc;
        case 'W':
            bc.set_range('0', '9');
            bc.set_range('A', 'Z');
            bc.set_range('a', 'z');
            bc.set('_');
            bc.invert();
            return bc;
        case 's':
            bc.set(' ');
            bc.set('\t');
            bc.set('\r');
            bc.set('\n');
            bc.set('\f');
            bc.set('\v');
            return bc;
        case 'S':
            bc.set(' ');
            bc.set('\t');
            bc.set('\r');
            bc.set('\n');
            bc.set('\f');
            bc.set('\v');
            bc.invert();
            return bc;
        case 'n':
            bc.set('\n');
            return bc;
        case 'r':
            bc.set('\r');
            return bc;
        case 't':
            bc.set('\t');
            return bc;
        default:
            bc.set(static_cast<uint8_t>(esc));
            return bc;
    }
}

class RegexParser {
public:
    static constexpr uint32_t kMaxParseDepth = 64;

    RegexParser(std::string_view pat, bool case_insensitive)
        : pat_(pat), ci_(case_insensitive) {}

    std::unique_ptr<AstNode> parse() {
        auto root = parse_expr();
        if (pos_ != pat_.size()) {
            throw std::invalid_argument("Unexpected trailing character in regex pattern");
        }
        return root;
    }

private:
    bool eof() const noexcept { return pos_ >= pat_.size(); }
    char peek() const noexcept { return pat_[pos_]; }
    char get() noexcept { return pat_[pos_++]; }

    std::unique_ptr<AstNode> parse_expr() {
        auto first = parse_branch();
        if (eof() || peek() != '|') {
            return first;
        }
        auto alt = std::make_unique<AstNode>();
        alt->kind = AstNode::Kind::Alt;
        alt->children.push_back(std::move(first));
        while (!eof() && peek() == '|') {
            get();
            alt->children.push_back(parse_branch());
        }
        return alt;
    }

    std::unique_ptr<AstNode> parse_branch() {
        auto seq = std::make_unique<AstNode>();
        seq->kind = AstNode::Kind::Concat;
        while (!eof() && peek() != '|' && peek() != ')') {
            seq->children.push_back(parse_piece());
        }
        if (seq->children.empty()) {
            auto empty = std::make_unique<AstNode>();
            empty->kind = AstNode::Kind::Empty;
            return empty;
        }
        if (seq->children.size() == 1) {
            return std::move(seq->children[0]);
        }
        return seq;
    }

    std::unique_ptr<AstNode> parse_piece() {
        auto node = parse_atom();
        while (!eof()) {
            const char c = peek();
            if (c == '*' || c == '+' || c == '?') {
                get();
                // Support optional lazy modifier '?' (e.g. '.*?') cleanly as standard Thompson repetition
                if (!eof() && peek() == '?') {
                    get();
                }
                auto rep = std::make_unique<AstNode>();
                rep->kind = AstNode::Kind::Repeat;
                rep->children.push_back(std::move(node));
                if (c == '*') {
                    rep->min_rep = 0;
                    rep->max_rep = 0xFFFFFFFFu;
                } else if (c == '+') {
                    rep->min_rep = 1;
                    rep->max_rep = 0xFFFFFFFFu;
                } else {
                    rep->min_rep = 0;
                    rep->max_rep = 1;
                }
                node = std::move(rep);
            } else if (c == '{') {
                const std::size_t save = pos_;
                get();
                uint32_t min_r = 0;
                uint32_t max_r = 0;
                if (!parse_uint(min_r)) {
                    pos_ = save;
                    break;
                }
                if (!eof() && peek() == '}') {
                    get();
                    max_r = min_r;
                } else if (!eof() && peek() == ',') {
                    get();
                    if (!eof() && peek() == '}') {
                        get();
                        max_r = 0xFFFFFFFFu;
                    } else if (parse_uint(max_r) && !eof() && peek() == '}') {
                        get();
                    } else {
                        pos_ = save;
                        break;
                    }
                } else {
                    pos_ = save;
                    break;
                }
                if (min_r > 64 || (max_r != 0xFFFFFFFFu && (max_r > 128 || max_r < min_r))) {
                    throw std::invalid_argument("Regex quantifier bounds exceed safe limit");
                }
                auto rep = std::make_unique<AstNode>();
                rep->kind = AstNode::Kind::Repeat;
                rep->children.push_back(std::move(node));
                rep->min_rep = min_r;
                rep->max_rep = max_r;
                node = std::move(rep);
            } else {
                break;
            }
        }
        return node;
    }

    bool parse_uint(uint32_t& out) noexcept {
        if (eof() || !std::isdigit(static_cast<unsigned char>(peek()))) {
            return false;
        }
        uint32_t val = 0;
        while (!eof() && std::isdigit(static_cast<unsigned char>(peek()))) {
            const uint32_t digit = static_cast<uint32_t>(get() - '0');
            if (val < 1000000u) {
                val = val * 10u + digit;
            }
        }
        out = val;
        return true;
    }

    std::unique_ptr<AstNode> parse_atom() {
        const char c = get();
        if (c == '*' || c == '+' || c == '?') {
            throw std::invalid_argument("Unexpected quantifier without preceding atom");
        }
        if (c == '(') {
            if (++depth_ > kMaxParseDepth) {
                throw std::invalid_argument("Regex nesting depth exceeds safe limit");
            }
            // Support non-capturing (?:...) cleanly
            if (pos_ + 1 < pat_.size() && pat_[pos_] == '?' && pat_[pos_ + 1] == ':') {
                pos_ += 2;
            }
            auto inner = parse_expr();
            if (eof() || get() != ')') {
                throw std::invalid_argument("Unclosed '(' in regex pattern");
            }
            --depth_;
            return inner;
        }
        if (c == '[') {
            return parse_char_class();
        }
        if (c == '.') {
            auto node = std::make_unique<AstNode>();
            node->kind = AstNode::Kind::Class;
            node->bclass.set_all();
            return node;
        }
        if (c == '\\') {
            if (eof()) {
                throw std::invalid_argument("Trailing backslash in regex pattern");
            }
            const char esc = get();
            auto node = std::make_unique<AstNode>();
            node->kind = AstNode::Kind::Class;
            node->bclass = make_escape_class(esc);
            if (ci_ && esc != 'd' && esc != 'D' && esc != 's' && esc != 'S' && esc != 'w' && esc != 'W') {
                node->bclass.fold_ascii_case();
            }
            return node;
        }
        auto node = std::make_unique<AstNode>();
        node->kind = AstNode::Kind::Class;
        node->bclass.set(static_cast<uint8_t>(c));
        if (ci_) {
            node->bclass.fold_ascii_case();
        }
        return node;
    }

    static bool is_shorthand_escape(char esc) noexcept {
        return esc == 'd' || esc == 'D' || esc == 'w' || esc == 'W' || esc == 's' || esc == 'S';
    }

    static uint8_t decode_single_class_escape(char esc) noexcept {
        switch (esc) {
            case 'n': return '\n';
            case 'r': return '\r';
            case 't': return '\t';
            case 'f': return '\f';
            case 'v': return '\v';
            default:  return static_cast<uint8_t>(esc);
        }
    }

    std::unique_ptr<AstNode> parse_char_class() {
        bool negate = false;
        if (!eof() && peek() == '^') {
            negate = true;
            get();
        }
        ByteClass bc{};
        bool first = true;
        while (!eof() && (first || peek() != ']')) {
            first = false;
            const char ch = get();
            uint8_t lo = 0;
            if (ch == '\\') {
                if (eof()) {
                    throw std::invalid_argument("Unterminated escape in character class");
                }
                const char esc = get();
                if (is_shorthand_escape(esc)) {
                    bc.merge(make_escape_class(esc));
                    continue;
                }
                lo = decode_single_class_escape(esc);
            } else {
                lo = static_cast<uint8_t>(ch);
            }

            if (!eof() && peek() == '-' && pos_ + 1 < pat_.size() && pat_[pos_ + 1] != ']') {
                get();  // consume '-'
                const char end_ch = get();
                uint8_t hi = 0;
                if (end_ch == '\\') {
                    if (eof()) {
                        throw std::invalid_argument("Unterminated escape in character class range");
                    }
                    const char esc_hi = get();
                    if (is_shorthand_escape(esc_hi)) {
                        throw std::invalid_argument("Shorthand escape cannot terminate character range");
                    }
                    hi = decode_single_class_escape(esc_hi);
                } else {
                    hi = static_cast<uint8_t>(end_ch);
                }
                if (lo > hi) {
                    throw std::invalid_argument("Invalid descending range in character class");
                }
                bc.set_range(lo, hi);
            } else {
                bc.set(lo);
            }
        }
        if (eof() || get() != ']') {
            throw std::invalid_argument("Unclosed '[' in regex pattern");
        }
        if (ci_) {
            bc.fold_ascii_case();
        }
        if (negate) {
            bc.invert();
        }
        auto node = std::make_unique<AstNode>();
        node->kind = AstNode::Kind::Class;
        node->bclass = bc;
        return node;
    }

    std::string_view pat_;
    std::size_t pos_ = 0;
    uint32_t depth_ = 0;
    bool ci_ = false;
};

struct NfaState {
    bool has_class = false;
    ByteClass bclass{};
    uint32_t class_target = 0;
    std::vector<uint32_t> eps;
};

struct NfaFragment {
    uint32_t start = 0;
    uint32_t accept = 0;
};

class NfaBuilder {
public:
    explicit NfaBuilder(std::size_t max_states = 16384u) : max_states_(max_states) {}

    uint32_t add_state() {
        if (states_.size() >= max_states_) {
            throw std::invalid_argument("NFA state budget exceeded while compiling regex pattern");
        }
        const uint32_t id = static_cast<uint32_t>(states_.size());
        states_.emplace_back();
        return id;
    }

    NfaFragment build(const AstNode& node) {
        switch (node.kind) {
            case AstNode::Kind::Empty: {
                const uint32_t s = add_state();
                const uint32_t a = add_state();
                states_[s].eps.push_back(a);
                return {s, a};
            }
            case AstNode::Kind::Class: {
                const uint32_t s = add_state();
                const uint32_t a = add_state();
                states_[s].has_class = true;
                states_[s].bclass = node.bclass;
                states_[s].class_target = a;
                return {s, a};
            }
            case AstNode::Kind::Concat: {
                NfaFragment acc = build(*node.children[0]);
                for (std::size_t i = 1; i < node.children.size(); ++i) {
                    const NfaFragment rhs = build(*node.children[i]);
                    states_[acc.accept].eps.push_back(rhs.start);
                    acc.accept = rhs.accept;
                }
                return acc;
            }
            case AstNode::Kind::Alt: {
                const uint32_t s = add_state();
                const uint32_t a = add_state();
                for (const auto& child : node.children) {
                    const NfaFragment sub = build(*child);
                    states_[s].eps.push_back(sub.start);
                    states_[sub.accept].eps.push_back(a);
                }
                return {s, a};
            }
            case AstNode::Kind::Repeat: {
                const AstNode& sub_ast = *node.children[0];
                uint32_t cur_start = add_state();
                uint32_t cur_end = cur_start;

                // Mandatory repetitions: min_rep copies
                for (uint32_t i = 0; i < node.min_rep; ++i) {
                    const NfaFragment copy = build(sub_ast);
                    states_[cur_end].eps.push_back(copy.start);
                    cur_end = copy.accept;
                }

                if (node.max_rep == 0xFFFFFFFFu) {
                    // Unbounded tail: (sub)*
                    const NfaFragment loop = build(sub_ast);
                    const uint32_t after = add_state();
                    states_[cur_end].eps.push_back(loop.start);
                    states_[cur_end].eps.push_back(after);
                    states_[loop.accept].eps.push_back(loop.start);
                    states_[loop.accept].eps.push_back(after);
                    cur_end = after;
                } else {
                    // Optional tail: (max_rep - min_rep) optional copies
                    const uint32_t opt_count = node.max_rep - node.min_rep;
                    for (uint32_t i = 0; i < opt_count; ++i) {
                        const NfaFragment opt = build(sub_ast);
                        const uint32_t after = add_state();
                        states_[cur_end].eps.push_back(opt.start);
                        states_[cur_end].eps.push_back(after);
                        states_[opt.accept].eps.push_back(after);
                        cur_end = after;
                    }
                }
                return {cur_start, cur_end};
            }
        }
        throw std::invalid_argument("Unknown AST node kind");
    }

    std::size_t max_states_ = 16384u;
    std::vector<NfaState> states_;
};

using BitSet = std::vector<uint64_t>;

struct BitSetHash {
    std::size_t operator()(const BitSet& bs) const noexcept {
        std::size_t h = 14695981039346656037ull;
        for (uint64_t w : bs) {
            h ^= w;
            h *= 1099511628211ull;
        }
        return h;
    }
};

void bitset_set(BitSet& bs, uint32_t idx) noexcept {
    bs[idx >> 6u] |= (uint64_t{1} << (idx & 63u));
}

bool bitset_test(const BitSet& bs, uint32_t idx) noexcept {
    return (bs[idx >> 6u] & (uint64_t{1} << (idx & 63u))) != 0;
}

bool bitset_empty(const BitSet& bs) noexcept {
    for (uint64_t w : bs) {
        if (w != 0) return false;
    }
    return true;
}

BitSet epsilon_closure(
    const std::vector<NfaState>& states,
    const BitSet& seed,
    std::size_t words
) {
    BitSet closed = seed;
    std::vector<uint32_t> stack;
    for (std::size_t w = 0; w < words; ++w) {
        uint64_t bits = seed[w];
        while (bits != 0) {
            const unsigned tz = static_cast<unsigned>(__builtin_ctzll(bits));
            stack.push_back(static_cast<uint32_t>((w << 6u) + tz));
            bits &= (bits - 1u);
        }
    }
    while (!stack.empty()) {
        const uint32_t u = stack.back();
        stack.pop_back();
        for (uint32_t nxt : states[u].eps) {
            if (!bitset_test(closed, nxt)) {
                bitset_set(closed, nxt);
                stack.push_back(nxt);
            }
        }
    }
    return closed;
}

}  // namespace

CompiledDfa CompiledDfa::compile(std::string_view pattern, DfaCompileOptions options) {
    if (pattern.empty()) {
        throw std::invalid_argument("Regex pattern cannot be empty");
    }
    if (options.max_dfa_states == 0) {
        throw std::invalid_argument("max_dfa_states must be >= 1");
    }
    // Clamp below kDeadState - 1 so local dead-row mapping never collides with kDeadState (0xFFFF).
    const uint32_t effective_max_dfa =
        std::min<uint32_t>(options.max_dfa_states, static_cast<uint32_t>(CompiledDfa::kDeadState - 1u));
    const std::size_t max_nfa_states = std::min<std::size_t>(
        8192u,
        std::max<std::size_t>(512u, static_cast<std::size_t>(effective_max_dfa) / 2u)
    );

    RegexParser parser(pattern, options.case_insensitive);
    auto ast = parser.parse();

    NfaBuilder builder(max_nfa_states);
    NfaFragment frag = builder.build(*ast);

    if (options.unanchored) {
        // Prepend .* self-loop so any substring match enters accepting state in strictly O(n)
        const uint32_t prefix_start = builder.add_state();
        const uint32_t prefix_loop = builder.add_state();
        builder.states_[prefix_start].eps.push_back(prefix_loop);
        builder.states_[prefix_start].eps.push_back(frag.start);
        builder.states_[prefix_loop].has_class = true;
        builder.states_[prefix_loop].bclass.set_all();
        builder.states_[prefix_loop].class_target = prefix_start;
        frag.start = prefix_start;
    }

    const std::size_t nfa_n = builder.states_.size();
    const std::size_t words = (nfa_n + 63u) / 64u;

    BitSet start_seed(words, 0);
    bitset_set(start_seed, frag.start);
    BitSet start_set = epsilon_closure(builder.states_, start_seed, words);

    CompiledDfa dfa;
    dfa.pattern_ = std::string(pattern);
    dfa.nfa_states_ = nfa_n;
    dfa.start_state_ = 0;
    dfa.unanchored_ = options.unanchored;

    std::unordered_map<BitSet, uint16_t, BitSetHash> state_map;
    std::vector<BitSet> dfa_sets;
    std::queue<uint16_t> bfs;

    state_map.emplace(start_set, uint16_t{0});
    dfa_sets.push_back(start_set);
    DfaStateRow first_row{};
    first_row.next.fill(kDeadState);
    first_row.accepting = bitset_test(start_set, frag.accept) ? 1 : 0;
    dfa.rows_.push_back(first_row);
    dfa.accepting_.push_back(first_row.accepting);
    bfs.push(0);

    std::array<BitSet, 256> moves;
    for (auto& mv : moves) {
        mv.assign(words, 0);
    }

    while (!bfs.empty()) {
        const uint16_t sid = bfs.front();
        bfs.pop();
        if (options.unanchored && dfa.rows_[sid].accepting != 0) {
            // Unanchored substring match reached accepting state: make it absorbing (sticky)
            // so post-match NFA subset permutations collapse into 1 cache-friendly state.
            dfa.rows_[sid].next.fill(sid);
            continue;
        }
        const BitSet current = dfa_sets[sid];

        for (auto& mv : moves) {
            std::fill(mv.begin(), mv.end(), uint64_t{0});
        }

        // Collect all outgoing byte transitions from active NFA states in `current`
        for (std::size_t w = 0; w < words; ++w) {
            uint64_t bits = current[w];
            while (bits != 0) {
                const unsigned tz = static_cast<unsigned>(__builtin_ctzll(bits));
                const uint32_t u = static_cast<uint32_t>((w << 6u) + tz);
                bits &= (bits - 1u);

                const NfaState& st = builder.states_[u];
                if (!st.has_class) continue;
                for (std::size_t cw = 0; cw < 4; ++cw) {
                    uint64_t cb = st.bclass.bits[cw];
                    while (cb != 0) {
                        const unsigned btz = static_cast<unsigned>(__builtin_ctzll(cb));
                        const std::size_t byte_val = (cw << 6u) + btz;
                        bitset_set(moves[byte_val], st.class_target);
                        cb &= (cb - 1u);
                    }
                }
            }
        }

        // Memoize raw move_set -> target DFA state ID within this row to accelerate compilation
        std::unordered_map<BitSet, uint16_t, BitSetHash> row_cache;
        for (std::size_t b = 0; b < 256; ++b) {
            if (bitset_empty(moves[b])) {
                dfa.rows_[sid].next[b] = kDeadState;
                continue;
            }
            auto rc_it = row_cache.find(moves[b]);
            if (rc_it != row_cache.end()) {
                dfa.rows_[sid].next[b] = rc_it->second;
                continue;
            }

            BitSet closed = epsilon_closure(builder.states_, moves[b], words);
            auto sm_it = state_map.find(closed);
            uint16_t target_id = kDeadState;
            if (sm_it != state_map.end()) {
                target_id = sm_it->second;
            } else {
                if (dfa.rows_.size() >= effective_max_dfa) {
                    throw std::invalid_argument(
                        "DFA state budget exceeded while compiling regex pattern"
                    );
                }
                target_id = static_cast<uint16_t>(dfa.rows_.size());
                state_map.emplace(closed, target_id);
                dfa_sets.push_back(closed);
                DfaStateRow new_row{};
                new_row.next.fill(kDeadState);
                new_row.accepting = bitset_test(closed, frag.accept) ? 1 : 0;
                dfa.rows_.push_back(new_row);
                dfa.accepting_.push_back(new_row.accepting);
                bfs.push(target_id);
            }
            row_cache.emplace(moves[b], target_id);
            dfa.rows_[sid].next[b] = target_id;
        }
    }

    return dfa;
}

bool CompiledDfa::matches(std::span<const uint8_t> data) const noexcept {
    if (rows_.empty()) return false;
    uint16_t st = start_state_;
    const uint8_t* acc = accepting_.data();
    const DfaStateRow* table = rows_.data();
    if (unanchored_) {
        if (acc[st] != 0) return true;
        for (uint8_t b : data) {
            st = table[st].next[b];
            if (st == kDeadState) return false;
            if (acc[st] != 0) return true;
        }
        return false;
    }
    for (uint8_t b : data) {
        st = table[st].next[b];
        if (st == kDeadState) return false;
    }
    return acc[st] != 0;
}

bool CompiledDfa::matches(std::string_view text) const noexcept {
    return matches(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(text.data()), text.size()
    ));
}

}  // namespace laminar
