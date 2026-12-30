#include "laminar_decoders.hpp"

#include <cmath>

namespace laminar {

namespace {

[[nodiscard]] constexpr bool is_covert_invisible_cp(uint32_t cp) noexcept {
    if (cp >= 0xE0000u && cp <= 0xE007Fu) return true;  // Unicode Tags (ASCII smuggling)
    if (cp >= 0x200Bu && cp <= 0x200Fu) return true;    // Zero-width & directional marks
    if (cp >= 0x202Au && cp <= 0x202Eu) return true;    // BiDi embeddings/overrides
    if (cp >= 0x2060u && cp <= 0x206Fu) return true;    // Word joiner, invisible ops, BiDi isolates
    if (cp >= 0xFFF9u && cp <= 0xFFFBu) return true;    // Interlinear annotation controls
    if (cp == 0x00ADu || cp == 0x034Fu || cp == 0x061Cu || cp == 0x180Eu || cp == 0xFEFFu) {
        return true;
    }
    return false;
}

[[nodiscard]] constexpr int8_t hex_nibble(uint8_t b) noexcept {
    if (b >= '0' && b <= '9') return static_cast<int8_t>(b - '0');
    if (b >= 'a' && b <= 'f') return static_cast<int8_t>(10 + (b - 'a'));
    if (b >= 'A' && b <= 'F') return static_cast<int8_t>(10 + (b - 'A'));
    return -1;
}

[[nodiscard]] constexpr bool is_token_char(uint8_t b) noexcept {
    return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
           b == '+' || b == '/' || b == '=' || b == '_' || b == '-' || b == '.';
}

// Compile-time Q32.32 fixed-point table for c * log2(c), c in [0..48].
// Computed via constexpr Taylor/Halley ln(x) so zero std::log2 calls occur at runtime
// and incremental sliding-window updates have ZERO floating-point accumulation drift.
consteval double ce_ln(double x) noexcept {
    // Reduce x into [0.5, 1.5] via powers of 2
    constexpr double kLn2 = 0.693147180559945309417232121458176568;
    int exp2 = 0;
    while (x > 1.5) {
        x *= 0.5;
        ++exp2;
    }
    while (x < 0.5) {
        x *= 2.0;
        --exp2;
    }
    // ln(x) = 2 * (y + y^3/3 + y^5/5 + ...), y = (x-1)/(x+1)
    const double y = (x - 1.0) / (x + 1.0);
    const double y2 = y * y;
    double term = y;
    double sum = 0.0;
    for (int k = 1; k <= 31; k += 2) {
        sum += term / static_cast<double>(k);
        term *= y2;
    }
    return 2.0 * sum + static_cast<double>(exp2) * kLn2;
}

consteval std::array<int64_t, SlidingEntropyMonitor::kWindowSize + 1> build_clog2c_q32() noexcept {
    constexpr double kInvLn2 = 1.442695040888963407359924681001892137;
    constexpr double kScale = 4294967296.0;  // 2^32
    std::array<int64_t, SlidingEntropyMonitor::kWindowSize + 1> tbl{};
    tbl[0] = 0;
    for (std::size_t c = 1; c <= SlidingEntropyMonitor::kWindowSize; ++c) {
        const double dc = static_cast<double>(c);
        const double val = dc * ce_ln(dc) * kInvLn2;
        tbl[c] = static_cast<int64_t>(val * kScale + 0.5);
    }
    return tbl;
}

inline constexpr auto kCLog2CQ32 = build_clog2c_q32();
inline constexpr double kLog2Window =
    ce_ln(static_cast<double>(SlidingEntropyMonitor::kWindowSize)) *
    1.442695040888963407359924681001892137;

void emit_utf8_codepoint(
    uint32_t cp,
    void (*emit_byte)(void*, uint8_t) noexcept,
    void* ctx
) noexcept {
    if (!emit_byte) return;
    if (cp < 0x80u) {
        emit_byte(ctx, static_cast<uint8_t>(cp));
    } else if (cp < 0x800u) {
        emit_byte(ctx, static_cast<uint8_t>(0xC0u | (cp >> 6u)));
        emit_byte(ctx, static_cast<uint8_t>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        emit_byte(ctx, static_cast<uint8_t>(0xE0u | (cp >> 12u)));
        emit_byte(ctx, static_cast<uint8_t>(0x80u | ((cp >> 6u) & 0x3Fu)));
        emit_byte(ctx, static_cast<uint8_t>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        emit_byte(ctx, static_cast<uint8_t>(0xF0u | (cp >> 18u)));
        emit_byte(ctx, static_cast<uint8_t>(0x80u | ((cp >> 12u) & 0x3Fu)));
        emit_byte(ctx, static_cast<uint8_t>(0x80u | ((cp >> 6u) & 0x3Fu)));
        emit_byte(ctx, static_cast<uint8_t>(0x80u | (cp & 0x3Fu)));
    }
}

}  // namespace

// ============================================================================
// Lane 1 & 2: Utf8TagStripDecoder
// ============================================================================

void Utf8TagStripDecoder::flush_pending_hi(const Callbacks& cb) noexcept {
    if (hi_raw_len_ > 0) {
        if (cb.on_clean_byte) {
            for (uint8_t i = 0; i < hi_raw_len_; ++i) {
                cb.on_clean_byte(cb.ctx, hi_raw_buf_[i]);
            }
        }
        hi_raw_len_ = 0;
    }
    pending_hi_surrogate_ = 0;
}

void Utf8TagStripDecoder::flush_raw_invalid(const Callbacks& cb) noexcept {
    flush_pending_hi(cb);
    if (cb.on_clean_byte) {
        for (uint8_t i = 0; i < raw_len_; ++i) {
            cb.on_clean_byte(cb.ctx, raw_buf_[i]);
        }
    }
    codepoint_ = 0;
    expected_cont_ = 0;
    raw_len_ = 0;
}

void Utf8TagStripDecoder::emit_codepoint(uint32_t cp, const Callbacks& cb) noexcept {
    // Recombine CESU-8 / WTF-8 surrogate pairs (e.g. U+DB40 + U+DCxx -> U+E00xx Unicode Tag)
    if (pending_hi_surrogate_ != 0) {
        if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            const uint32_t combined =
                0x10000u +
                ((static_cast<uint32_t>(pending_hi_surrogate_) - 0xD800u) << 10u) +
                (cp - 0xDC00u);
            pending_hi_surrogate_ = 0;
            if (combined >= 0xE0000u && combined <= 0xE007Fu) {
                hi_raw_len_ = 0;
                if (cb.on_covert_codepoint) {
                    cb.on_covert_codepoint(cb.ctx, combined, true);
                }
                if (combined >= 0xE0020u && combined <= 0xE007Eu && cb.on_tag_ascii) {
                    cb.on_tag_ascii(cb.ctx, static_cast<uint8_t>(combined - 0xE0000u));
                }
                return;
            }
            if (is_covert_invisible_cp(combined)) {
                hi_raw_len_ = 0;
                if (cb.on_covert_codepoint) {
                    cb.on_covert_codepoint(cb.ctx, combined, false);
                }
                return;
            }
            if (cb.on_clean_byte) {
                for (uint8_t i = 0; i < hi_raw_len_; ++i) {
                    cb.on_clean_byte(cb.ctx, hi_raw_buf_[i]);
                }
                for (uint8_t i = 0; i < raw_len_; ++i) {
                    cb.on_clean_byte(cb.ctx, raw_buf_[i]);
                }
            }
            hi_raw_len_ = 0;
            return;
        }
        flush_pending_hi(cb);
    }

    if (cp >= 0xD800u && cp <= 0xDBFFu) {
        pending_hi_surrogate_ = static_cast<uint16_t>(cp);
        hi_raw_len_ = raw_len_;
        for (uint8_t i = 0; i < raw_len_; ++i) {
            hi_raw_buf_[i] = raw_buf_[i];
        }
        return;
    }

    if (cp >= 0xE0000u && cp <= 0xE007Fu) {
        if (cb.on_covert_codepoint) {
            cb.on_covert_codepoint(cb.ctx, cp, true);
        }
        if (cp >= 0xE0020u && cp <= 0xE007Eu && cb.on_tag_ascii) {
            cb.on_tag_ascii(cb.ctx, static_cast<uint8_t>(cp - 0xE0000u));
        }
        // Strip invisible Unicode Tag bytes from clean stream so split tokens reassemble!
        return;
    }
    if (is_covert_invisible_cp(cp)) {
        if (cb.on_covert_codepoint) {
            cb.on_covert_codepoint(cb.ctx, cp, false);
        }
        // Strip zero-width / BiDi characters so "s\u200bk-proj-..." reassembles to "sk-proj-..."!
        return;
    }
    if (cb.on_clean_byte) {
        for (uint8_t i = 0; i < raw_len_; ++i) {
            cb.on_clean_byte(cb.ctx, raw_buf_[i]);
        }
    }
}

void Utf8TagStripDecoder::feed(uint8_t byte, const Callbacks& cb) noexcept {
    if (expected_cont_ > 0) {
        if ((byte & 0xC0u) == 0x80u) {
            codepoint_ = (codepoint_ << 6u) | static_cast<uint32_t>(byte & 0x3Fu);
            raw_buf_[raw_len_++] = byte;
            --expected_cont_;
            if (expected_cont_ == 0) {
                emit_codepoint(codepoint_, cb);
                codepoint_ = 0;
                raw_len_ = 0;
            }
            return;
        }
        // Broken UTF-8 continuation: flush buffered bytes and re-process current byte
        flush_raw_invalid(cb);
    }

    if (byte < 0x80u) {
        if (pending_hi_surrogate_ != 0) {
            flush_pending_hi(cb);
        }
        if (cb.on_clean_byte) {
            cb.on_clean_byte(cb.ctx, byte);
        }
        return;
    }

    if ((byte & 0xE0u) == 0xC0u) {
        codepoint_ = static_cast<uint32_t>(byte & 0x1Fu);
        expected_cont_ = 1;
        raw_buf_[0] = byte;
        raw_len_ = 1;
    } else if ((byte & 0xF0u) == 0xE0u) {
        codepoint_ = static_cast<uint32_t>(byte & 0x0Fu);
        expected_cont_ = 2;
        raw_buf_[0] = byte;
        raw_len_ = 1;
    } else if ((byte & 0xF8u) == 0xF0u) {
        codepoint_ = static_cast<uint32_t>(byte & 0x07u);
        expected_cont_ = 3;
        raw_buf_[0] = byte;
        raw_len_ = 1;
    } else {
        if (pending_hi_surrogate_ != 0) {
            flush_pending_hi(cb);
        }
        if (cb.on_clean_byte) {
            cb.on_clean_byte(cb.ctx, byte);
        }
    }
}

void Utf8TagStripDecoder::finish(const Callbacks& cb) noexcept {
    if (hi_raw_len_ > 0) {
        flush_pending_hi(cb);
    }
    if (raw_len_ > 0) {
        flush_raw_invalid(cb);
    }
}

// ============================================================================
// Lane 3: JsonUnicodeDecoder
// ============================================================================

void JsonUnicodeDecoder::flush_pending(const Callbacks& cb) noexcept {
    if (cb.on_decoded_byte) {
        for (uint8_t i = 0; i < pending_len_; ++i) {
            cb.on_decoded_byte(cb.ctx, pending_raw_[i]);
        }
    }
    pending_len_ = 0;
    state_ = State::Normal;
    hex_len_ = 0;
    hex_val_ = 0;
}

void JsonUnicodeDecoder::emit_unit(uint16_t unit, const Callbacks& cb) noexcept {
    // Handle UTF-16 surrogate pair recombination (e.g. \uDB40\uDC69 -> U+E0069 = Tag 'i')
    if (pending_hi_surrogate_ != 0) {
        if (unit >= 0xDC00u && unit <= 0xDFFFu) {
            const uint32_t cp =
                0x10000u +
                ((static_cast<uint32_t>(pending_hi_surrogate_) - 0xD800u) << 10u) +
                (static_cast<uint32_t>(unit) - 0xDC00u);
            pending_hi_surrogate_ = 0;
            if (cp >= 0xE0000u && cp <= 0xE007Fu) {
                if (cb.on_covert_codepoint) {
                    cb.on_covert_codepoint(cb.ctx, cp, true);
                }
                if (cp >= 0xE0020u && cp <= 0xE007Eu && cb.on_tag_ascii) {
                    cb.on_tag_ascii(cb.ctx, static_cast<uint8_t>(cp - 0xE0000u));
                }
                return;
            }
            if (is_covert_invisible_cp(cp)) {
                if (cb.on_covert_codepoint) {
                    cb.on_covert_codepoint(cb.ctx, cp, false);
                }
                return;
            }
            emit_utf8_codepoint(cp, cb.on_decoded_byte, cb.ctx);
            return;
        }
        // Unpaired high surrogate: discard pending and handle current unit normally
        pending_hi_surrogate_ = 0;
    }

    if (unit >= 0xD800u && unit <= 0xDBFFu) {
        pending_hi_surrogate_ = unit;
        return;
    }

    if (is_covert_invisible_cp(unit)) {
        if (cb.on_covert_codepoint) {
            cb.on_covert_codepoint(cb.ctx, unit, false);
        }
        return;
    }

    emit_utf8_codepoint(unit, cb.on_decoded_byte, cb.ctx);
}

void JsonUnicodeDecoder::feed(uint8_t byte, const Callbacks& cb) noexcept {
    switch (state_) {
        case State::Normal:
            if (byte == '\\') {
                state_ = State::SawBackslash;
                pending_raw_[0] = '\\';
                pending_len_ = 1;
            } else {
                pending_hi_surrogate_ = 0;
                if (cb.on_decoded_byte) {
                    cb.on_decoded_byte(cb.ctx, byte);
                }
            }
            return;

        case State::SawBackslash:
            if (byte == 'u' || byte == 'U') {
                state_ = State::CollectingHex;
                pending_raw_[pending_len_++] = byte;
                hex_len_ = 0;
                hex_val_ = 0;
            } else if (byte == '/' || byte == '"' || byte == 't' ||
                       byte == 'n' || byte == 'r' || byte == 'f' || byte == 'b') {
                // RFC 8259 standard JSON string escapes (closes \/, \t, \n evasion differentials)
                pending_hi_surrogate_ = 0;
                pending_len_ = 0;
                state_ = State::Normal;
                uint8_t decoded = byte;
                if (byte == 't') decoded = '\t';
                else if (byte == 'n') decoded = '\n';
                else if (byte == 'r') decoded = '\r';
                else if (byte == 'f') decoded = '\f';
                else if (byte == 'b') decoded = '\b';
                if (cb.on_decoded_byte) {
                    cb.on_decoded_byte(cb.ctx, decoded);
                }
            } else if (byte == '\\') {
                // Preserve pending_hi_surrogate_ across '\\' so double-escaped JSON-in-JSON
                // surrogate pairs (\\uDB40\\uDCxx) still recombine into Unicode Tags!
                flush_pending(cb);
                state_ = State::SawBackslash;
                pending_raw_[0] = '\\';
                pending_len_ = 1;
            } else {
                pending_hi_surrogate_ = 0;
                flush_pending(cb);
                if (cb.on_decoded_byte) {
                    cb.on_decoded_byte(cb.ctx, byte);
                }
            }
            return;

        case State::CollectingHex: {
            const int8_t nib = hex_nibble(byte);
            if (nib >= 0) {
                hex_val_ = static_cast<uint16_t>((hex_val_ << 4u) | static_cast<uint16_t>(nib));
                pending_raw_[pending_len_++] = byte;
                ++hex_len_;
                if (hex_len_ == 4) {
                    const uint16_t decoded_u = hex_val_;
                    pending_len_ = 0;
                    state_ = State::Normal;
                    hex_len_ = 0;
                    hex_val_ = 0;
                    emit_unit(decoded_u, cb);
                }
            } else {
                pending_hi_surrogate_ = 0;
                flush_pending(cb);
                feed(byte, cb);
            }
            return;
        }
    }
}

void JsonUnicodeDecoder::finish(const Callbacks& cb) noexcept {
    if (pending_len_ > 0) {
        flush_pending(cb);
    }
    pending_hi_surrogate_ = 0;
}

// ============================================================================
// Lane 4: PhasedBase64Decoder (4-Phase Offset-Independent Streaming Base64)
// ============================================================================

void PhasedBase64Decoder::reset() noexcept {
    for (uint8_t p = 0; p < 4; ++p) {
        phases_[p].skip_remaining = p;
        phases_[p].qlen = 0;
        phases_[p].emitted_since_delim = false;
    }
}

void PhasedBase64Decoder::flush_partial(
    PhaseState& st,
    uint8_t p,
    const Callbacks& cb
) noexcept {
    flush_partial_fast(st, p, [&cb](uint8_t ph, uint8_t b) noexcept {
        if (cb.on_phase_byte) {
            cb.on_phase_byte(cb.ctx, ph, b);
        }
    });
}

void PhasedBase64Decoder::feed(uint8_t byte, const Callbacks& cb) noexcept {
    feed_fast(byte, [&cb](uint8_t ph, uint8_t b) noexcept {
        if (cb.on_phase_byte) {
            cb.on_phase_byte(cb.ctx, ph, b);
        }
    });
}

void PhasedBase64Decoder::finish(const Callbacks& cb) noexcept {
    for (uint8_t p = 0; p < 4; ++p) {
        PhaseState& st = phases_[p];
        flush_partial(st, p, cb);
        st.skip_remaining = p;
        st.emitted_since_delim = false;
    }
}

// ============================================================================
// Lane 5: UrlHexDecoder (%XX and \xNN)
// ============================================================================

void UrlHexDecoder::flush_pending(const Callbacks& cb) noexcept {
    if (cb.on_decoded_byte) {
        for (uint8_t i = 0; i < pending_len_; ++i) {
            cb.on_decoded_byte(cb.ctx, pending_raw_[i]);
        }
    }
    pending_len_ = 0;
    first_nibble_ = 0;
    redecode_active_ = false;
    state_ = State::Normal;
}

void UrlHexDecoder::feed(uint8_t byte, const Callbacks& cb) noexcept {
    switch (state_) {
        case State::Normal:
            if (byte == '%') {
                state_ = State::PctHex1;
                pending_raw_[0] = '%';
                pending_len_ = 1;
            } else if (byte == '\\') {
                state_ = State::SawBackslash;
                pending_raw_[0] = '\\';
                pending_len_ = 1;
            } else if (cb.on_decoded_byte) {
                cb.on_decoded_byte(cb.ctx, byte);
            }
            return;

        case State::PctHex1: {
            const int8_t nib = hex_nibble(byte);
            if (nib >= 0) {
                first_nibble_ = static_cast<uint8_t>(nib);
                pending_raw_[pending_len_++] = byte;
                state_ = State::PctHex2;
            } else {
                flush_pending(cb);
                feed(byte, cb);
            }
            return;
        }

        case State::PctHex2: {
            const int8_t nib = hex_nibble(byte);
            if (nib >= 0) {
                const uint8_t decoded =
                    static_cast<uint8_t>((first_nibble_ << 4u) | static_cast<uint8_t>(nib));
                pending_len_ = 0;
                first_nibble_ = 0;
                if (decoded == '%' && !redecode_active_) {
                    // Bounded 2-layer URL percent decoding (closes %25XX double-encoding bypasses)
                    redecode_active_ = true;
                    state_ = State::PctHex1;
                    pending_raw_[0] = '%';
                    pending_len_ = 1;
                    return;
                }
                redecode_active_ = false;
                state_ = State::Normal;
                if (cb.on_decoded_byte) {
                    cb.on_decoded_byte(cb.ctx, decoded);
                }
            } else {
                flush_pending(cb);
                feed(byte, cb);
            }
            return;
        }

        case State::SawBackslash:
            if (byte == 'x' || byte == 'X') {
                pending_raw_[pending_len_++] = byte;
                state_ = State::SlashXHex1;
            } else {
                flush_pending(cb);
                feed(byte, cb);
            }
            return;

        case State::SlashXHex1: {
            const int8_t nib = hex_nibble(byte);
            if (nib >= 0) {
                first_nibble_ = static_cast<uint8_t>(nib);
                pending_raw_[pending_len_++] = byte;
                state_ = State::SlashXHex2;
            } else {
                flush_pending(cb);
                feed(byte, cb);
            }
            return;
        }

        case State::SlashXHex2: {
            const int8_t nib = hex_nibble(byte);
            if (nib >= 0) {
                const uint8_t decoded =
                    static_cast<uint8_t>((first_nibble_ << 4u) | static_cast<uint8_t>(nib));
                pending_len_ = 0;
                first_nibble_ = 0;
                state_ = State::Normal;
                if (cb.on_decoded_byte) {
                    cb.on_decoded_byte(cb.ctx, decoded);
                }
            } else {
                flush_pending(cb);
                feed(byte, cb);
            }
            return;
        }
    }
}

void UrlHexDecoder::finish(const Callbacks& cb) noexcept {
    if (pending_len_ > 0) {
        flush_pending(cb);
    }
}

// ============================================================================
// O(1) Q32.32 Fixed-Point Sliding-Window Shannon Entropy Monitor
// ============================================================================

void SlidingEntropyMonitor::reset_token_run() noexcept {
    // O(run_len_) sparse clearing instead of 304-byte memset on every word boundary.
    for (std::size_t i = 0; i < run_len_; ++i) {
        freq_[ring_[i]] = 0;
    }
    ring_pos_ = 0;
    run_len_ = 0;
    sum_c_log2_c_q32_ = 0;
    upper_cnt_ = 0;
    lower_cnt_ = 0;
    digit_cnt_ = 0;
}

void SlidingEntropyMonitor::update_classes(uint8_t byte, int delta) noexcept {
    if (byte >= 'A' && byte <= 'Z') {
        upper_cnt_ = static_cast<uint16_t>(static_cast<int>(upper_cnt_) + delta);
    } else if (byte >= 'a' && byte <= 'z') {
        lower_cnt_ = static_cast<uint16_t>(static_cast<int>(lower_cnt_) + delta);
    } else if (byte >= '0' && byte <= '9') {
        digit_cnt_ = static_cast<uint16_t>(static_cast<int>(digit_cnt_) + delta);
    }
}

bool SlidingEntropyMonitor::feed(uint8_t byte, double threshold_bits) noexcept {
    if (!is_token_char(byte)) {
        if (run_len_ > 0) {
            reset_token_run();
        }
        return false;
    }

    if (run_len_ == kWindowSize) {
        const uint8_t out_b = ring_[ring_pos_];
        const uint8_t old_cnt = freq_[out_b];
        sum_c_log2_c_q32_ -= (kCLog2CQ32[old_cnt] - kCLog2CQ32[old_cnt - 1u]);
        freq_[out_b] = static_cast<uint8_t>(old_cnt - 1u);
        update_classes(out_b, -1);
    } else {
        ++run_len_;
    }

    ring_[ring_pos_] = byte;
    ring_pos_ = (ring_pos_ + 1u) % kWindowSize;
    const uint8_t prev_cnt = freq_[byte];
    const uint8_t next_cnt = static_cast<uint8_t>(prev_cnt + 1u);
    sum_c_log2_c_q32_ += (kCLog2CQ32[next_cnt] - kCLog2CQ32[prev_cnt]);
    freq_[byte] = next_cnt;
    update_classes(byte, +1);

    if (run_len_ == kWindowSize && upper_cnt_ >= 4u && lower_cnt_ >= 4u && digit_cnt_ >= 4u) {
        constexpr double kInvScale = 1.0 / 4294967296.0;
        const double mean_clog2c =
            (static_cast<double>(sum_c_log2_c_q32_) * kInvScale) /
            static_cast<double>(kWindowSize);
        const double entropy = std::max(0.0, kLog2Window - mean_clog2c);
        if (entropy > peak_bits_) {
            peak_bits_ = entropy;
        }
        // Fail-closed: treat NaN threshold as default rather than disabling entropy detection.
        const double eff_threshold =
            std::isnan(threshold_bits) ? kDefaultThresholdBits : threshold_bits;
        if (entropy >= eff_threshold && !triggered_) {
            triggered_ = true;
            return true;
        }
    }
    return false;
}

}  // namespace laminar
