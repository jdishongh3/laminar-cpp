#pragma once

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <functional>

#include "laminar_types.hpp"

namespace laminar {

// ============================================================================
// Lane 1 & 2: Incremental UTF-8 Decoder, Unicode Tag (U+E0000-U+E007F)
// ASCII-Smuggling Extractor, and Zero-Width/BiDi Stripper (100% chunk-invariant).
// ============================================================================
class Utf8TagStripDecoder {
public:
    struct Callbacks {
        void (*on_clean_byte)(void* ctx, uint8_t byte) noexcept = nullptr;
        void (*on_tag_ascii)(void* ctx, uint8_t ascii_byte) noexcept = nullptr;
        void (*on_covert_codepoint)(void* ctx, uint32_t codepoint, bool is_unicode_tag) noexcept = nullptr;
        void* ctx = nullptr;
    };

    void reset() noexcept {
        codepoint_ = 0;
        expected_cont_ = 0;
        raw_len_ = 0;
        pending_hi_surrogate_ = 0;
        hi_raw_len_ = 0;
    }

    void feed(uint8_t byte, const Callbacks& cb) noexcept;
    void finish(const Callbacks& cb) noexcept;

private:
    void flush_pending_hi(const Callbacks& cb) noexcept;
    void flush_raw_invalid(const Callbacks& cb) noexcept;
    void emit_codepoint(uint32_t cp, const Callbacks& cb) noexcept;

    uint32_t codepoint_ = 0;
    uint8_t expected_cont_ = 0;
    uint8_t raw_len_ = 0;
    std::array<uint8_t, 4> raw_buf_{};
    uint16_t pending_hi_surrogate_ = 0;
    uint8_t hi_raw_len_ = 0;
    std::array<uint8_t, 4> hi_raw_buf_{};
};

// ============================================================================
// Lane 3: Incremental JSON `\uXXXX` + UTF-16 Surrogate-Pair (`\uDB40\uDCxx`)
// Decoder. Reconstructs JSON-escaped ASCII secrets AND JSON-escaped Unicode
// Tag smuggling across arbitrary 1-byte chunk splits.
// ============================================================================
class JsonUnicodeDecoder {
public:
    struct Callbacks {
        void (*on_decoded_byte)(void* ctx, uint8_t byte) noexcept = nullptr;
        void (*on_tag_ascii)(void* ctx, uint8_t ascii_byte) noexcept = nullptr;
        void (*on_covert_codepoint)(void* ctx, uint32_t codepoint, bool is_unicode_tag) noexcept = nullptr;
        void* ctx = nullptr;
    };

    void reset() noexcept {
        state_ = State::Normal;
        hex_len_ = 0;
        hex_val_ = 0;
        pending_hi_surrogate_ = 0;
        pending_len_ = 0;
    }

    void feed(uint8_t byte, const Callbacks& cb) noexcept;
    void finish(const Callbacks& cb) noexcept;

private:
    enum class State : uint8_t {
        Normal = 0,
        SawBackslash = 1,
        CollectingHex = 2,
    };

    void flush_pending(const Callbacks& cb) noexcept;
    void emit_unit(uint16_t unit, const Callbacks& cb) noexcept;

    State state_ = State::Normal;
    uint8_t hex_len_ = 0;
    uint16_t hex_val_ = 0;
    uint16_t pending_hi_surrogate_ = 0;
    uint8_t pending_len_ = 0;
    std::array<uint8_t, 8> pending_raw_{};
};

namespace detail {

[[nodiscard]] consteval std::array<int8_t, 256> build_b64_table() noexcept {
    std::array<int8_t, 256> tbl{};
    for (int8_t& v : tbl) v = -1;
    for (uint8_t c = 'A'; c <= 'Z'; ++c) tbl[c] = static_cast<int8_t>(c - 'A');
    for (uint8_t c = 'a'; c <= 'z'; ++c) tbl[c] = static_cast<int8_t>(26 + (c - 'a'));
    for (uint8_t c = '0'; c <= '9'; ++c) tbl[c] = static_cast<int8_t>(52 + (c - '0'));
    tbl[static_cast<uint8_t>('+')] = 62;
    tbl[static_cast<uint8_t>('-')] = 62;  // URL-safe Base64
    tbl[static_cast<uint8_t>('/')] = 63;
    tbl[static_cast<uint8_t>('_')] = 63;  // URL-safe Base64
    tbl[static_cast<uint8_t>('=')] = 64;  // Padding marker
    return tbl;
}

inline constexpr std::array<int8_t, 256> kB64Table = build_b64_table();

}  // namespace detail

// ============================================================================
// Lane 4: 4-Phase Offset-Independent Streaming Base64 Decoder.
// Maintains 4 simultaneous mod-4 Base64 frame decoders over every contiguous
// Base64-alphabet run so Base64-encoded secrets/directives starting at ANY
// offset (0, 1, 2, or 3) inside arbitrary prose are decoded verbatim across
// arbitrary 1-byte chunk splits with ZERO heap allocations.
// ============================================================================
class PhasedBase64Decoder {
public:
    struct Callbacks {
        void (*on_phase_byte)(void* ctx, uint8_t phase, uint8_t byte) noexcept = nullptr;
        void* ctx = nullptr;
    };

    PhasedBase64Decoder() noexcept { reset(); }

    void reset() noexcept;
    void feed(uint8_t byte, const Callbacks& cb) noexcept;
    void finish(const Callbacks& cb) noexcept;

    // Zero-indirect-call hot-path template for inlining inside LaminarSession::feed_chunk.
    template <typename OnPhaseByteFn>
    inline void feed_fast(uint8_t byte, OnPhaseByteFn&& on_phase_byte) noexcept {
        const int8_t val = detail::kB64Table[byte];
        if (val < 0) {
            for (uint8_t p = 0; p < 4; ++p) {
                PhaseState& st = phases_[p];
                flush_partial_fast(st, p, on_phase_byte);
                if (st.emitted_since_delim) {
                    on_phase_byte(p, 0x00u);
                    st.emitted_since_delim = false;
                }
                st.skip_remaining = p;
            }
            return;
        }

        for (uint8_t p = 0; p < 4; ++p) {
            PhaseState& st = phases_[p];
            if (st.skip_remaining > 0) {
                --st.skip_remaining;
                continue;
            }
            st.qvals[st.qlen++] = static_cast<uint8_t>(val);
            if (st.qlen == 4) {
                const uint8_t v0 = st.qvals[0];
                const uint8_t v1 = st.qvals[1];
                const uint8_t v2 = st.qvals[2];
                const uint8_t v3 = st.qvals[3];
                st.qlen = 0;

                if (v0 < 64u && v1 < 64u) {
                    const uint8_t b0 = static_cast<uint8_t>((v0 << 2u) | (v1 >> 4u));
                    on_phase_byte(p, b0);
                    st.emitted_since_delim = true;
                    if (v2 < 64u) {
                        const uint8_t b1 = static_cast<uint8_t>((v1 << 4u) | (v2 >> 2u));
                        on_phase_byte(p, b1);
                        if (v3 < 64u) {
                            const uint8_t b2 = static_cast<uint8_t>((v2 << 6u) | v3);
                            on_phase_byte(p, b2);
                        }
                    }
                }
            }
        }
    }

private:
    struct PhaseState {
        uint8_t skip_remaining = 0;
        uint8_t qlen = 0;
        bool emitted_since_delim = false;
        std::array<uint8_t, 4> qvals{};
    };

    template <typename OnPhaseByteFn>
    static inline void flush_partial_fast(
        PhaseState& st,
        uint8_t p,
        OnPhaseByteFn&& on_phase_byte
    ) noexcept {
        if (st.qlen >= 2u) {
            const uint8_t v0 = st.qvals[0];
            const uint8_t v1 = st.qvals[1];
            if (v0 < 64u && v1 < 64u) {
                const uint8_t b0 = static_cast<uint8_t>((v0 << 2u) | (v1 >> 4u));
                on_phase_byte(p, b0);
                st.emitted_since_delim = true;
                if (st.qlen == 3u) {
                    const uint8_t v2 = st.qvals[2];
                    if (v2 < 64u) {
                        const uint8_t b1 = static_cast<uint8_t>((v1 << 4u) | (v2 >> 2u));
                        on_phase_byte(p, b1);
                    }
                }
            }
        }
        st.qlen = 0;
    }

    void flush_partial(PhaseState& st, uint8_t phase, const Callbacks& cb) noexcept;
    std::array<PhaseState, 4> phases_{};
};

// ============================================================================
// Lane 5: Incremental URL Percent (`%XX`) + Hex Escape (`\xNN`) Decoder.
// ============================================================================
class UrlHexDecoder {
public:
    struct Callbacks {
        void (*on_decoded_byte)(void* ctx, uint8_t byte) noexcept = nullptr;
        void* ctx = nullptr;
    };

    void reset() noexcept {
        state_ = State::Normal;
        first_nibble_ = 0;
        pending_len_ = 0;
        redecode_active_ = false;
    }

    void feed(uint8_t byte, const Callbacks& cb) noexcept;
    void finish(const Callbacks& cb) noexcept;

private:
    enum class State : uint8_t {
        Normal = 0,
        PctHex1 = 1,
        PctHex2 = 2,
        SawBackslash = 3,
        SlashXHex1 = 4,
        SlashXHex2 = 5,
    };

    void flush_pending(const Callbacks& cb) noexcept;

    State state_ = State::Normal;
    uint8_t first_nibble_ = 0;
    uint8_t pending_len_ = 0;
    bool redecode_active_ = false;
    std::array<uint8_t, 4> pending_raw_{};
};

// ============================================================================
// O(1)-Per-Byte Fixed-Point (Q32.32) 64-Byte Sliding-Window Shannon Entropy
// Monitor. Zero floating-point drift and zero std::log2 calls on the hot path.
// Only evaluates contiguous credential-like token runs (>= 48 chars with mixed
// upper+lower+digit classes) to eliminate false positives on prose and code.
// ============================================================================
class SlidingEntropyMonitor {
public:
    static constexpr std::size_t kWindowSize = 48;
    static constexpr double kDefaultThresholdBits = 4.65;

    SlidingEntropyMonitor() noexcept { reset(); }

    void reset() noexcept {
        ring_.fill(0);
        freq_.fill(0);
        ring_pos_ = 0;
        run_len_ = 0;
        sum_c_log2_c_q32_ = 0;
        upper_cnt_ = 0;
        lower_cnt_ = 0;
        digit_cnt_ = 0;
        peak_bits_ = 0.0;
        triggered_ = false;
    }

    // Feed a single raw byte; returns true the first time a high-entropy secret token is observed.
    [[nodiscard]] bool feed(uint8_t byte, double threshold_bits = kDefaultThresholdBits) noexcept;

    [[nodiscard]] double peak_entropy_bits() const noexcept { return peak_bits_; }
    [[nodiscard]] bool triggered() const noexcept { return triggered_; }

private:
    void reset_token_run() noexcept;
    void update_classes(uint8_t byte, int delta) noexcept;

    std::array<uint8_t, kWindowSize> ring_{};
    std::array<uint8_t, 256> freq_{};
    std::size_t ring_pos_ = 0;
    std::size_t run_len_ = 0;
    int64_t sum_c_log2_c_q32_ = 0;
    uint16_t upper_cnt_ = 0;
    uint16_t lower_cnt_ = 0;
    uint16_t digit_cnt_ = 0;
    double peak_bits_ = 0.0;
    bool triggered_ = false;
};

}  // namespace laminar
