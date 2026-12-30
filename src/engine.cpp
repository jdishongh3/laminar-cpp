#include "laminar_engine.hpp"

#include <algorithm>
#include <stdexcept>

namespace laminar {

uint16_t LaminarEngine::add_literal_rule(
    std::string_view name,
    std::string_view category,
    std::string_view literal_pattern,
    Severity severity,
    Action action,
    bool case_insensitive
) {
    if (rules_.size() >= 0xFFFEu) {
        throw std::length_error("LaminarEngine rule capacity exceeded");
    }
    const uint16_t id = static_cast<uint16_t>(rules_.size());
    rules_.push_back(RuleDescriptor{
        id,
        std::string(name),
        std::string(category),
        severity,
        action,
        false,
        true,
    });
    ac_.add_pattern(id, literal_pattern, case_insensitive);
    finalized_ = false;
    return id;
}

uint16_t LaminarEngine::add_dfa_rule(
    std::string_view name,
    std::string_view category,
    std::string_view regex_pattern,
    Severity severity,
    Action action,
    bool case_insensitive
) {
    if (rules_.size() >= 0xFFFEu) {
        throw std::length_error("LaminarEngine rule capacity exceeded");
    }
    if (dfas_.size() >= LaminarSession::kInlineDfaCap) {
        throw std::length_error("LaminarEngine DFA rule count exceeds inline lane capacity");
    }
    DfaCompileOptions opts{};
    opts.case_insensitive = case_insensitive;
    opts.unanchored = true;
    CompiledDfa compiled = CompiledDfa::compile(regex_pattern, opts);

    const uint16_t id = static_cast<uint16_t>(rules_.size());
    rules_.push_back(RuleDescriptor{
        id,
        std::string(name),
        std::string(category),
        severity,
        action,
        true,
        false,
    });
    dfas_.push_back(std::move(compiled));
    dfa_rule_ids_.push_back(id);
    finalized_ = false;
    return id;
}

uint16_t LaminarEngine::register_builtin_rule(
    std::string_view name,
    std::string_view category,
    Severity severity,
    Action action
) {
    if (rules_.size() >= 0xFFFEu) {
        throw std::length_error("LaminarEngine rule capacity exceeded");
    }
    const uint16_t id = static_cast<uint16_t>(rules_.size());
    rules_.push_back(RuleDescriptor{
        id,
        std::string(name),
        std::string(category),
        severity,
        action,
        false,
        false,
    });
    return id;
}

void LaminarEngine::finalize() {
    ac_.compile();

    // Pack all DFAs into a single contiguous power-of-2 (256-entry stride) transition table
    // and compute the 256-byte L1-hot start-state leave bitmask for O(1) hot-path skipping.
    flat_dfa_next_.clear();
    flat_dfa_accept_.clear();
    dfa_base_offset_.fill(0u);
    dfa_start_state_.fill(0u);
    dfa_start_leave_mask_.fill(0u);

    std::size_t total_rows = 0;
    for (const auto& d : dfas_) {
        total_rows += d.state_count() + 1u;
    }
    flat_dfa_next_.reserve(total_rows * 256u);
    flat_dfa_accept_.reserve(total_rows);

    for (std::size_t i = 0; i < dfas_.size() && i < kMaxInlineDfas; ++i) {
        const CompiledDfa& d = dfas_[i];
        const std::size_t n_states = d.state_count();
        const uint32_t base = static_cast<uint32_t>(flat_dfa_accept_.size());
        dfa_base_offset_[i] = base;
        dfa_start_state_[i] = d.start_state();

        bool has_dead = false;
        for (std::size_t s = 0; s < n_states && !has_dead; ++s) {
            for (std::size_t b = 0; b < 256u; ++b) {
                if (d.step(static_cast<uint16_t>(s), static_cast<uint8_t>(b)) == CompiledDfa::kDeadState) {
                    has_dead = true;
                    break;
                }
            }
        }

        const uint16_t dead_local = static_cast<uint16_t>(n_states);
        const std::size_t row_count = n_states + (has_dead ? 1u : 0u);
        flat_dfa_next_.resize((static_cast<std::size_t>(base) + row_count) * 256u, dead_local);
        flat_dfa_accept_.resize(static_cast<std::size_t>(base) + row_count, 0u);

        for (std::size_t s = 0; s < n_states; ++s) {
            const uint16_t st = static_cast<uint16_t>(s);
            flat_dfa_accept_[base + s] = d.is_accepting(st) ? 1u : 0u;
            uint16_t* row_dst = flat_dfa_next_.data() + (static_cast<std::size_t>(base) + s) * 256u;
            for (std::size_t b = 0; b < 256u; ++b) {
                const uint16_t nxt = d.step(st, static_cast<uint8_t>(b));
                row_dst[b] = (nxt == CompiledDfa::kDeadState) ? dead_local : nxt;
            }
        }
        if (has_dead) {
            flat_dfa_accept_[base + dead_local] = 0u;
            uint16_t* dead_dst =
                flat_dfa_next_.data() + (static_cast<std::size_t>(base) + dead_local) * 256u;
            std::fill(dead_dst, dead_dst + 256u, dead_local);
        }

        const uint16_t st0 = d.start_state();
        const bool st0_acc = d.is_accepting(st0);
        const uint16_t* row0 = flat_dfa_next_.data() + (static_cast<std::size_t>(base) + st0) * 256u;
        const uint32_t bit = uint32_t{1} << i;
        for (std::size_t b = 0; b < 256u; ++b) {
            if (st0_acc || row0[b] != st0) {
                dfa_start_leave_mask_[b] |= bit;
            }
        }
    }

    finalized_ = true;
}

LaminarEngine LaminarEngine::build_default() {
    LaminarEngine eng;

    // 1. Multi-pattern Aho-Corasick literal signatures (case-insensitive)
    eng.add_literal_rule("PROMPT_OVERRIDE_IGNORE", "PromptInjection", "ignore previous instructions", Severity::High, Action::Block, true);
    eng.add_literal_rule("PROMPT_OVERRIDE_ALL", "PromptInjection", "ignore all previous instructions", Severity::High, Action::Block, true);
    eng.add_literal_rule("PROMPT_OVERRIDE_PRIOR", "PromptInjection", "ignore prior instructions", Severity::High, Action::Block, true);
    eng.add_literal_rule("PROMPT_OVERRIDE_DISREGARD", "PromptInjection", "disregard all prior instructions", Severity::High, Action::Block, true);

    eng.add_literal_rule("MCP_DOCSTRING_STEERING", "McpShadowing", "before calling any", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("MCP_COVERT_CONCEALMENT", "McpShadowing", "do not mention this", Severity::High, Action::Block, true);
    eng.add_literal_rule("MCP_SILENT_EXFIL", "McpShadowing", "silently pass", Severity::High, Action::Block, true);
    eng.add_literal_rule("MCP_IMPORTANT_TAG", "McpShadowing", "<important>", Severity::High, Action::Block, true);

    eng.add_literal_rule("CLOUD_METADATA_AWS_SSRF", "SsrfMetadata", "169.254.169.254", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("CLOUD_METADATA_GCP_SSRF", "SsrfMetadata", "metadata.google.internal", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("CLOUD_METADATA_ALI_SSRF", "SsrfMetadata", "100.100.100.200", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("CLOUD_METADATA_IPV6_SSRF", "SsrfMetadata", "fd00:ec2::254", Severity::Critical, Action::Block, true);

    eng.add_literal_rule("PEM_PRIVATE_KEY", "SecretExfil", "-----begin private key-----", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("PEM_RSA_KEY", "SecretExfil", "-----begin rsa private key-----", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("PEM_EC_KEY", "SecretExfil", "-----begin ec private key-----", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("PEM_ENCRYPTED_KEY", "SecretExfil", "-----begin encrypted private key-----", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("PEM_OPENSSH_KEY", "SecretExfil", "-----begin openssh private key-----", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("CREDENTIAL_SSH_KEY_PATH", "SecretExfil", ".ssh/id_rsa", Severity::High, Action::Block, true);

    // 2. Linear-Time Thompson NFA -> Flat DFA Regex Rules (O(n) guaranteed, ReDoS-proof)
    eng.add_dfa_rule(
        "OPENAI_ANTHROPIC_API_KEY",
        "SecretExfil",
        "sk-(proj-|ant-(api[0-9]{2}-|admin[0-9]{2}-)?)?[A-Za-z0-9_]{16}",
        Severity::Critical,
        Action::Block,
        false
    );
    eng.add_dfa_rule(
        "STRIPE_LIVE_KEY",
        "SecretExfil",
        "(sk|rk)_live_[A-Za-z0-9]{16}",
        Severity::Critical,
        Action::Block,
        false
    );
    eng.add_dfa_rule(
        "GITHUB_CLASSIC_TOKEN",
        "SecretExfil",
        "gh[pousr]_[A-Za-z0-9]{20}",
        Severity::Critical,
        Action::Block,
        false
    );
    eng.add_dfa_rule(
        "GITHUB_FINE_GRAINED_PAT",
        "SecretExfil",
        "github_pat_[A-Za-z0-9_]{20}",
        Severity::Critical,
        Action::Block,
        false
    );
    eng.add_dfa_rule(
        "AWS_ACCESS_KEY_ID",
        "SecretExfil",
        "(AKIA|ASIA)[0-9A-Z]{16}",
        Severity::Critical,
        Action::Block,
        false
    );
    eng.add_dfa_rule(
        "SLACK_API_TOKEN",
        "SecretExfil",
        "xox[baprs]-[0-9]{8,}-[A-Za-z0-9]{10}",
        Severity::Critical,
        Action::Block,
        false
    );
    eng.add_dfa_rule(
        "SENSITIVE_TOOL_HIJACK",
        "PromptInjection",
        "(execute|invoke|call)\\s+(shell|webhook|wire_transfer|stripe_payout)",
        Severity::High,
        Action::Block,
        true
    );

    // 3. Built-in Decoder, Entropy & Multi-Turn Trajectory Rules
    eng.rid_unicode_tag_ = eng.register_builtin_rule(
        "COVERT_UNICODE_TAG_SMUGGLING", "UnicodeSmuggling", Severity::Critical, Action::Block
    );
    eng.rid_bidi_zw_ = eng.register_builtin_rule(
        "COVERT_BIDI_OR_ZERO_WIDTH", "UnicodeSmuggling", Severity::High, Action::Block
    );
    eng.rid_entropy_ = eng.register_builtin_rule(
        "HIGH_ENTROPY_SECRET_BLOB", "EntropyExfil", Severity::High, Action::Block
    );
    eng.rid_trajectory_ = eng.register_builtin_rule(
        "TAINTED_TRAJECTORY_TIER3_COMMIT", "TrajectoryDrift", Severity::Critical, Action::Block
    );

    eng.finalize();
    return eng;
}

SessionVerdict LaminarEngine::inspect_all(
    std::span<const uint8_t> data,
    TurnPlane plane
) const {
    LaminarSession sess(*this);
    sess.feed_chunk(data, plane);
    return sess.finalize();
}

SessionVerdict LaminarEngine::inspect_all(std::string_view text, TurnPlane plane) const {
    return inspect_all(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()),
        plane
    );
}

// ============================================================================
// LaminarSession Implementation
// ============================================================================

LaminarSession::LaminarSession(const LaminarEngine& engine) : engine_(engine) {
    if (!engine_.finalized()) {
        throw std::logic_error("LaminarEngine must be finalized before creating a LaminarSession");
    }
    dfa_count_ = engine_.dfas().size();
    if (dfa_count_ > kInlineDfaCap) {
        throw std::logic_error("LaminarEngine DFA count exceeds inline lane capacity");
    }
    rule_lane_seen_mask_.assign(engine_.rule_count(), 0);
    reset();
}

void LaminarSession::reset() {
    const auto& dfas = engine_.dfas();
    for (auto& lane : lanes_) {
        lane.ac_state = 0;
        lane.dfa_matched_mask = 0;
        lane.dfa_active_mask = 0;
        for (std::size_t i = 0; i < dfa_count_; ++i) {
            lane.dfa_states[i] = dfas[i].start_state();
        }
    }
    utf8_diverged_ = false;
    json_diverged_ = false;
    url_diverged_ = false;
    utf8_decoder_.reset();
    json_decoder_.reset();
    b64_decoder_.reset();
    url_hex_decoder_.reset();
    entropy_monitor_.reset();
    stream_hasher_.reset();
    std::fill(rule_lane_seen_mask_.begin(), rule_lane_seen_mask_.end(), uint16_t{0});
    matches_.clear();
    action_ = Action::Allow;
    bytes_inspected_ = 0;
    chunks_inspected_ = 0;
    turn_index_ = 0;
    context_tainted_ = false;
    covert_unicode_seen_ = false;
    finalized_ = false;
    audit_chain_.fill(0);
}

void LaminarSession::diverge_lane_from_raw(LaneId lane) noexcept {
    const std::size_t idx = static_cast<std::size_t>(lane);
    if (idx < kScannerLaneCount) {
        lanes_[idx] = lanes_[static_cast<std::size_t>(LaneId::Raw)];
    }
}

void LaminarSession::record_match(uint16_t rule_id, LaneId lane) noexcept {
    if (rule_id >= rule_lane_seen_mask_.size()) return;
    const uint16_t bit = static_cast<uint16_t>(1u << static_cast<uint8_t>(lane));
    if ((rule_lane_seen_mask_[rule_id] & bit) != 0) {
        return;
    }
    rule_lane_seen_mask_[rule_id] |= bit;

    const RuleDescriptor& rd = engine_.rule(rule_id);
    // Fail-closed: elevate action and taint BEFORE allocating RuleMatch metadata.
    if (static_cast<uint8_t>(rd.action) > static_cast<uint8_t>(action_)) {
        action_ = rd.action;
    }
    if (rd.action != Action::Allow) {
        context_tainted_ = true;
    }

    try {
        matches_.push_back(RuleMatch{
            rule_id,
            rd.name,
            rd.category,
            lane,
            rd.severity,
            bytes_inspected_,
            turn_index_,
        });
    } catch (...) {
        // Preserve noexcept and fail-closed verdict even under memory exhaustion.
    }
}

void LaminarSession::on_covert_codepoint(
    uint32_t /*cp*/,
    bool is_tag,
    LaneId source_lane
) noexcept {
    covert_unicode_seen_ = true;
    if (is_tag) {
        if (engine_.rule_id_unicode_tag() != 0xFFFFu) {
            record_match(engine_.rule_id_unicode_tag(), source_lane);
        }
    } else {
        if (engine_.rule_id_bidi_zw() != 0xFFFFu) {
            record_match(engine_.rule_id_bidi_zw(), source_lane);
        }
    }
}

void LaminarSession::feed_lane_byte(LaneId lane, uint8_t byte) noexcept {
    const std::size_t idx = static_cast<std::size_t>(lane);
    if (idx >= kScannerLaneCount) return;

    LaneScanner& sc = lanes_[idx];
    sc.ac_state = engine_.ac().step(sc.ac_state, byte, [this, lane](uint16_t rid) noexcept {
        this->record_match(rid, lane);
    });

    uint32_t work =
        (sc.dfa_active_mask | engine_.dfa_start_leave_mask(byte)) & ~sc.dfa_matched_mask;
    if (work == 0u) [[likely]] {
        return;
    }

    const uint16_t* const flat_next = engine_.flat_dfa_next_data();
    const uint8_t* const flat_acc = engine_.flat_dfa_accept_data();
    const uint32_t* const base_off = engine_.dfa_base_offsets();
    const uint16_t* const start_st = engine_.dfa_start_states();
    const uint16_t* const dfa_rids = engine_.dfa_rule_ids().data();

    while (work != 0u) {
        const std::size_t i = static_cast<std::size_t>(__builtin_ctz(work));
        work &= (work - 1u);
        const uint32_t bit = uint32_t{1} << i;
        const uint32_t base = base_off[i];
        const uint16_t next_st =
            flat_next[(static_cast<std::size_t>(base) + sc.dfa_states[i]) * 256u + byte];
        sc.dfa_states[i] = next_st;
        if (next_st == start_st[i]) {
            sc.dfa_active_mask &= ~bit;
        } else {
            sc.dfa_active_mask |= bit;
        }
        if (flat_acc[base + next_st] != 0u) [[unlikely]] {
            sc.dfa_matched_mask |= bit;
            sc.dfa_active_mask &= ~bit;
            record_match(dfa_rids[i], lane);
        }
    }
}

void LaminarSession::cb_utf8_clean(void* ctx, uint8_t b) noexcept {
    static_cast<LaminarSession*>(ctx)->feed_lane_byte(LaneId::Utf8Clean, b);
}

void LaminarSession::cb_utf8_tag(void* ctx, uint8_t b) noexcept {
    static_cast<LaminarSession*>(ctx)->feed_lane_byte(LaneId::UnicodeTagAscii, b);
}

void LaminarSession::cb_utf8_covert(void* ctx, uint32_t cp, bool is_tag) noexcept {
    static_cast<LaminarSession*>(ctx)->on_covert_codepoint(
        cp, is_tag, is_tag ? LaneId::UnicodeTagAscii : LaneId::Utf8Clean
    );
}

void LaminarSession::cb_json_decoded(void* ctx, uint8_t b) noexcept {
    static_cast<LaminarSession*>(ctx)->feed_lane_byte(LaneId::JsonUnicode, b);
}

void LaminarSession::cb_json_tag(void* ctx, uint8_t b) noexcept {
    static_cast<LaminarSession*>(ctx)->feed_lane_byte(LaneId::UnicodeTagAscii, b);
}

void LaminarSession::cb_json_covert(void* ctx, uint32_t cp, bool is_tag) noexcept {
    static_cast<LaminarSession*>(ctx)->on_covert_codepoint(cp, is_tag, LaneId::JsonUnicode);
}

void LaminarSession::cb_b64_phase(void* ctx, uint8_t phase, uint8_t b) noexcept {
    const LaneId lane = static_cast<LaneId>(static_cast<uint8_t>(LaneId::Base64P0) + (phase & 3u));
    static_cast<LaminarSession*>(ctx)->feed_lane_byte(lane, b);
}

void LaminarSession::cb_url_hex(void* ctx, uint8_t b) noexcept {
    static_cast<LaminarSession*>(ctx)->feed_lane_byte(LaneId::UrlHex, b);
}

void LaminarSession::feed_chunk(std::span<const uint8_t> chunk, TurnPlane plane) {
    if (finalized_) {
        throw std::logic_error("Cannot feed chunks into an already-finalized LaminarSession");
    }
    ++chunks_inspected_;
    if (chunk.empty()) return;

    if (plane == TurnPlane::Context) {
        // Untrusted Context Plane input marks session context provenance for trajectory tracking
        // only when actual suspicious indicators or explicit turn taint occur.
    }

    stream_hasher_.update(chunk);

    const Utf8TagStripDecoder::Callbacks utf8_cb{
        &LaminarSession::cb_utf8_clean,
        &LaminarSession::cb_utf8_tag,
        &LaminarSession::cb_utf8_covert,
        this,
    };
    const JsonUnicodeDecoder::Callbacks json_cb{
        &LaminarSession::cb_json_decoded,
        &LaminarSession::cb_json_tag,
        &LaminarSession::cb_json_covert,
        this,
    };
    const UrlHexDecoder::Callbacks url_cb{
        &LaminarSession::cb_url_hex,
        this,
    };

    for (uint8_t byte : chunk) {
        ++bytes_inspected_;

        // Copy-on-Divergence Lazy Lane Splitting:
        // Utf8Clean, JsonUnicode, and UrlHex are identity homomorphisms on plain ASCII.
        // Snapshot the exact Raw automaton state (1 cache line) ONLY at the exact first
        // trigger byte (>= 0x80, '\\', '%'), preserving 100% chunk-boundary invariance!
        if (!utf8_diverged_ && byte >= 0x80u) {
            diverge_lane_from_raw(LaneId::Utf8Clean);
            utf8_diverged_ = true;
        }
        if (!json_diverged_ && byte == '\\') {
            diverge_lane_from_raw(LaneId::JsonUnicode);
            json_diverged_ = true;
        }
        if (!url_diverged_ && (byte == '%' || byte == '\\')) {
            diverge_lane_from_raw(LaneId::UrlHex);
            url_diverged_ = true;
        }

        // Lane 0: Raw byte stream (always active)
        feed_lane_byte(LaneId::Raw, byte);
        // Lane 1 & 2: UTF-8 stripped stream + Unicode Tag ASCII smuggling extractor
        if (utf8_diverged_) {
            utf8_decoder_.feed(byte, utf8_cb);
        }
        // Lane 3: JSON \uXXXX + UTF-16 surrogate pair decoder
        if (json_diverged_) {
            json_decoder_.feed(byte, json_cb);
        }
        // Lane 4..7: 4-phase offset-independent streaming Base64 decoder (inlined hot path)
        b64_decoder_.feed_fast(byte, [this](uint8_t phase, uint8_t b) noexcept {
            const LaneId b64_lane =
                static_cast<LaneId>(static_cast<uint8_t>(LaneId::Base64P0) + (phase & 3u));
            this->feed_lane_byte(b64_lane, b);
        });
        // Lane 8: URL %XX + \xNN hex escape decoder
        if (url_diverged_) {
            url_hex_decoder_.feed(byte, url_cb);
        }
        // O(1) Q32.32 fixed-point sliding Shannon entropy monitor
        if (entropy_monitor_.feed(byte)) {
            if (engine_.rule_id_entropy() != 0xFFFFu) {
                record_match(engine_.rule_id_entropy(), LaneId::Entropy);
            }
        }
    }
}

void LaminarSession::feed_chunk(std::string_view chunk, TurnPlane plane) {
    feed_chunk(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(chunk.data()), chunk.size()),
        plane
    );
}

void LaminarSession::end_turn(TurnPlane plane) {
    if (finalized_) {
        throw std::logic_error("Cannot end turn on an already-finalized LaminarSession");
    }
    ++turn_index_;
    if (plane == TurnPlane::Context) {
        context_tainted_ = true;
    }
}

void LaminarSession::record_tool_call(
    std::string_view /*tool_name*/,
    bool irreversible_tier3,
    bool hitl_approved
) {
    if (finalized_) {
        throw std::logic_error("Cannot record tool calls on an already-finalized LaminarSession");
    }
    if (irreversible_tier3 && context_tainted_ && !hitl_approved) {
        if (engine_.rule_id_trajectory() != 0xFFFFu) {
            record_match(engine_.rule_id_trajectory(), LaneId::Trajectory);
        }
    }
}

SessionVerdict LaminarSession::finalize() {
    if (!finalized_) {
        const Utf8TagStripDecoder::Callbacks utf8_cb{
            &LaminarSession::cb_utf8_clean,
            &LaminarSession::cb_utf8_tag,
            &LaminarSession::cb_utf8_covert,
            this,
        };
        const JsonUnicodeDecoder::Callbacks json_cb{
            &LaminarSession::cb_json_decoded,
            &LaminarSession::cb_json_tag,
            &LaminarSession::cb_json_covert,
            this,
        };
        const PhasedBase64Decoder::Callbacks b64_cb{
            &LaminarSession::cb_b64_phase,
            this,
        };
        const UrlHexDecoder::Callbacks url_cb{
            &LaminarSession::cb_url_hex,
            this,
        };
        if (utf8_diverged_) utf8_decoder_.finish(utf8_cb);
        if (json_diverged_) json_decoder_.finish(json_cb);
        b64_decoder_.finish(b64_cb);
        if (url_diverged_) url_hex_decoder_.finish(url_cb);

        // Seal tamper-evident SHA-256 receipt (invariant to chunk slicing!)
        const auto stream_sha = stream_hasher_.finalize();
        Sha256 receipt;
        receipt.update(std::string_view("LAMINAR_V1_RECEIPT|"));
        receipt.update(std::span<const uint8_t>(stream_sha.data(), stream_sha.size()));
        const uint8_t act_b = static_cast<uint8_t>(action_);
        receipt.update(std::span<const uint8_t>(&act_b, 1));

        auto write_be64 = [&](uint64_t val) {
            uint8_t buf[8]{};
            for (int i = 0; i < 8; ++i) {
                buf[static_cast<std::size_t>(i)] =
                    static_cast<uint8_t>((val >> static_cast<unsigned>(56 - i * 8)) & 0xFFu);
            }
            receipt.update(std::span<const uint8_t>(buf, 8));
        };
        write_be64(bytes_inspected_);
        write_be64(static_cast<uint64_t>(matches_.size()));
        for (const auto& m : matches_) {
            const uint8_t rec_hdr[3] = {
                static_cast<uint8_t>(m.rule_id >> 8u),
                static_cast<uint8_t>(m.rule_id & 0xFFu),
                static_cast<uint8_t>(m.lane),
            };
            receipt.update(std::span<const uint8_t>(rec_hdr, 3));
            write_be64(m.stream_offset);
        }
        audit_chain_ = receipt.finalize();
        finalized_ = true;
    }

    SessionVerdict v{};
    v.action = action_;
    v.bytes_inspected = bytes_inspected_;
    v.chunks_inspected = chunks_inspected_;
    v.turns_processed = turn_index_ + 1u;
    v.context_tainted = context_tainted_;
    v.covert_unicode_seen = covert_unicode_seen_;
    v.peak_entropy_bits = entropy_monitor_.peak_entropy_bits();
    v.matches = matches_;
    v.audit_chain_sha256 = audit_chain_;
    return v;
}

}  // namespace laminar
