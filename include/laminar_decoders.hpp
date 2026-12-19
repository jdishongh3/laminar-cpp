#pragma once

#include <array>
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
    }

    void feed(uint8_t byte, const Callbacks& cb) noexcept;
    void finish(const Callbacks& cb) noexcept;

private:
    void flush_raw_invalid(const Callbacks& cb) noexcept;
    void emit_codepoint(uint32_t cp, const Callbacks& cb) noexcept;

    uint32_t codepoint_ = 0;
    uint8_t expected_cont_ = 0;
    uint8_t raw_len_ = 0;
    std::array<uint8_t, 4> raw_buf_{};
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

private:
    struct PhaseState {
        uint8_t skip_remaining = 0;
        uint8_t qlen = 0;
        std::array<uint8_t, 4> qvals{};
    };

    void reset_run() noexcept;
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
        reset_token_run();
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
