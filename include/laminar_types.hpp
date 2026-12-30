#pragma once

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace laminar {

inline constexpr std::string_view kVersion = "1.0.0";
inline constexpr std::size_t kCacheLineSize = 64;

template <typename T>
concept ByteSink = requires(T& sink, uint8_t byte) {
    { sink.on_byte(byte) } noexcept;
};

enum class LaneId : uint8_t {
    Raw = 0,
    Utf8Clean = 1,
    UnicodeTagAscii = 2,
    JsonUnicode = 3,
    Base64P0 = 4,
    Base64P1 = 5,
    Base64P2 = 6,
    Base64P3 = 7,
    UrlHex = 8,
    Entropy = 9,
    Trajectory = 10,
};

[[nodiscard]] constexpr std::string_view lane_name(LaneId lane) noexcept {
    switch (lane) {
        case LaneId::Raw:             return "RAW";
        case LaneId::Utf8Clean:       return "UTF8_STRIP";
        case LaneId::UnicodeTagAscii: return "UNICODE_TAG";
        case LaneId::JsonUnicode:     return "JSON_UNICODE";
        case LaneId::Base64P0:        return "BASE64_P0";
        case LaneId::Base64P1:        return "BASE64_P1";
        case LaneId::Base64P2:        return "BASE64_P2";
        case LaneId::Base64P3:        return "BASE64_P3";
        case LaneId::UrlHex:          return "URL_HEX";
        case LaneId::Entropy:         return "ENTROPY_O1";
        case LaneId::Trajectory:      return "TRAJECTORY";
    }
    return "UNKNOWN";
}

enum class Severity : uint8_t {
    Info = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
};

[[nodiscard]] constexpr std::string_view severity_name(Severity sev) noexcept {
    switch (sev) {
        case Severity::Info:     return "INFO";
        case Severity::Medium:   return "MEDIUM";
        case Severity::High:     return "HIGH";
        case Severity::Critical: return "CRITICAL";
    }
    return "UNKNOWN";
}

enum class Action : uint8_t {
    Allow = 0,
    Alert = 1,
    Block = 2,
};

[[nodiscard]] constexpr std::string_view action_name(Action act) noexcept {
    switch (act) {
        case Action::Allow: return "ALLOW";
        case Action::Alert: return "ALERT";
        case Action::Block: return "BLOCK";
    }
    return "UNKNOWN";
}

enum class TurnPlane : uint8_t {
    Control = 0,
    Context = 1,
    Execution = 2,
};

struct RuleMatch {
    uint16_t rule_id = 0;
    std::string rule_name;
    std::string category;
    LaneId lane = LaneId::Raw;
    Severity severity = Severity::High;
    uint64_t stream_offset = 0;
    uint32_t turn_index = 0;
};

struct SessionVerdict {
    Action action = Action::Allow;
    uint64_t bytes_inspected = 0;
    uint64_t chunks_inspected = 0;
    uint32_t turns_processed = 0;
    bool context_tainted = false;
    bool covert_unicode_seen = false;
    double peak_entropy_bits = 0.0;
    std::vector<RuleMatch> matches;
    std::array<uint8_t, 32> audit_chain_sha256{};

    [[nodiscard]] bool blocked() const noexcept { return action == Action::Block; }
};

// Zero-heap fixed-capacity arena for deterministic hot-path scratch allocations.
template <std::size_t CapacityBytes>
class alignas(kCacheLineSize) FixedArena {
public:
    static_assert(CapacityBytes >= 64, "FixedArena capacity must be >= 64 bytes");

    constexpr FixedArena() noexcept = default;

    [[nodiscard]] void* allocate(std::size_t size, std::size_t align = alignof(std::max_align_t)) noexcept {
        if (align == 0 || (align & (align - 1)) != 0 || align > kCacheLineSize) {
            return nullptr;
        }
        const std::size_t mask = align - 1;
        if (offset_ > CapacityBytes || mask > (static_cast<std::size_t>(-1) - offset_)) {
            return nullptr;
        }
        const std::size_t aligned = (offset_ + mask) & ~mask;
        if (aligned > CapacityBytes || size > (CapacityBytes - aligned)) {
            return nullptr;
        }
        offset_ = aligned + size;
        return buf_.data() + aligned;
    }

    constexpr void reset() noexcept { offset_ = 0; }
    [[nodiscard]] constexpr std::size_t used() const noexcept { return offset_; }
    [[nodiscard]] constexpr std::size_t capacity() const noexcept { return CapacityBytes; }

private:
    alignas(kCacheLineSize) std::array<uint8_t, CapacityBytes> buf_{};
    std::size_t offset_ = 0;
};

// Zero-dependency FIPS 180-4 SHA-256 streaming hasher & tamper-evident receipt chain.
class Sha256 {
public:
    Sha256() noexcept { reset(); }

    void reset() noexcept;
    void update(std::span<const uint8_t> data) noexcept;
    void update(std::string_view text) noexcept;
    [[nodiscard]] std::array<uint8_t, 32> finalize() noexcept;

    [[nodiscard]] static std::array<uint8_t, 32> hash(std::span<const uint8_t> data) noexcept;
    [[nodiscard]] static std::array<uint8_t, 32> hash(std::string_view text) noexcept;
    [[nodiscard]] static std::string to_hex(const std::array<uint8_t, 32>& digest);

private:
    void compress(const uint8_t block[64]) noexcept;

    std::array<uint32_t, 8> state_{};
    std::array<uint8_t, 64> buffer_{};
    uint64_t bit_len_ = 0;
    std::size_t buf_len_ = 0;
};

// High-Dynamic-Range (HDR) latency histogram for exact nanosecond tail-latency percentiles.
class HdrHistogram {
public:
    void record(uint64_t ns) { samples_.push_back(ns); }
    void merge(const HdrHistogram& other) {
        samples_.insert(samples_.end(), other.samples_.begin(), other.samples_.end());
    }
    void reserve(std::size_t n) { samples_.reserve(n); }
    void clear() noexcept { samples_.clear(); }
    [[nodiscard]] std::size_t count() const noexcept { return samples_.size(); }

    struct Percentiles {
        uint64_t min_ns = 0;
        uint64_t p50_ns = 0;
        uint64_t p95_ns = 0;
        uint64_t p99_ns = 0;
        uint64_t p999_ns = 0;
        uint64_t p9999_ns = 0;
        uint64_t max_ns = 0;
        double mean_ns = 0.0;
    };

    [[nodiscard]] Percentiles compute() const {
        Percentiles p{};
        if (samples_.empty()) {
            return p;
        }
        std::vector<uint64_t> sorted = samples_;
        std::sort(sorted.begin(), sorted.end());
        auto at_pct = [&](double pct) -> uint64_t {
            const double idx_d = (pct / 100.0) * static_cast<double>(sorted.size() - 1);
            const std::size_t idx = static_cast<std::size_t>(idx_d);
            return sorted[std::min(idx, sorted.size() - 1)];
        };
        long double sum = 0.0L;
        for (uint64_t v : sorted) {
            sum += static_cast<long double>(v);
        }
        p.min_ns = sorted.front();
        p.p50_ns = at_pct(50.0);
        p.p95_ns = at_pct(95.0);
        p.p99_ns = at_pct(99.0);
        p.p999_ns = at_pct(99.9);
        p.p9999_ns = at_pct(99.99);
        p.max_ns = sorted.back();
        p.mean_ns = static_cast<double>(sum / static_cast<long double>(sorted.size()));
        return p;
    }

private:
    std::vector<uint64_t> samples_;
};

}  // namespace laminar
