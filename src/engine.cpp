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
    // Allow multiple literal patterns to share the same rule name if already registered, or create new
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
    DfaCompileOptions opts{};
    opts.case_insensitive = case_insensitive;
    opts.unanchored = true;
    dfas_.push_back(CompiledDfa::compile(regex_pattern, opts));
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
    eng.add_literal_rule("PEM_OPENSSH_KEY", "SecretExfil", "-----begin openssh private key-----", Severity::Critical, Action::Block, true);
    eng.add_literal_rule("CREDENTIAL_SSH_KEY_PATH", "SecretExfil", ".ssh/id_rsa", Severity::High, Action::Block, true);

    // 2. Linear-Time Thompson NFA -> Flat DFA Regex Rules (O(n) guaranteed, ReDoS-proof)
    eng.add_dfa_rule(
        "OPENAI_ANTHROPIC_API_KEY",
        "SecretExfil",
        "sk-(proj-|ant-)?[A-Za-z0-9_]{16}",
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
    matches_.push_back(RuleMatch{
        rule_id,
        rd.name,
        rd.category,
        lane,
        rd.severity,
        bytes_inspected_,
        turn_index_,
    });
    if (static_cast<uint8_t>(rd.action) > static_cast<uint8_t>(action_)) {
        action_ = rd.action;
    }
    context_tainted_ = true;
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

    const auto& dfas = engine_.dfas();
    const auto& dfa_rids = engine_.dfa_rule_ids();
    for (std::size_t i = 0; i < dfa_count_; ++i) {
        const uint16_t bit = static_cast<uint16_t>(1u << i);
        if ((sc.dfa_matched_mask & bit) != 0) {
            continue;
        }
        const uint16_t next_st = dfas[i].step(sc.dfa_states[i], byte);
        sc.dfa_states[i] = next_st;
        if (dfas[i].is_accepting(next_st)) {
            sc.dfa_matched_mask |= bit;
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
    const PhasedBase64Decoder::Callbacks b64_cb{
        &LaminarSession::cb_b64_phase,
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
        // Lane 4..7: 4-phase offset-independent streaming Base64 decoder
        b64_decoder_.feed(byte, b64_cb);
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
        const UrlHexDecoder::Callbacks url_cb{
            &LaminarSession::cb_url_hex,
            this,
        };
        if (utf8_diverged_) utf8_decoder_.finish(utf8_cb);
        if (json_diverged_) json_decoder_.finish(json_cb);
        if (url_diverged_) url_hex_decoder_.finish(url_cb);

        // Seal tamper-evident SHA-256 receipt (invariant to chunk slicing!)
        const auto stream_sha = stream_hasher_.finalize();
        Sha256 receipt;
        receipt.update(std::string_view("LAMINAR_V1_RECEIPT|"));
        receipt.update(std::span<const uint8_t>(stream_sha.data(), stream_sha.size()));
        const uint8_t act_b = static_cast<uint8_t>(action_);
        receipt.update(std::span<const uint8_t>(&act_b, 1));
        for (const auto& m : matches_) {
            const uint8_t rec_hdr[3] = {
                static_cast<uint8_t>(m.rule_id >> 8u),
                static_cast<uint8_t>(m.rule_id & 0xFFu),
                static_cast<uint8_t>(m.lane),
            };
            receipt.update(std::span<const uint8_t>(rec_hdr, 3));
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
