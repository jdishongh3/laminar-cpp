#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "laminar_types.hpp"

namespace laminar {

// Cache-line-padded, wait-free Single-Producer Single-Consumer (SPSC) Ring Buffer.
// Uses explicit C++20 acquire/release memory ordering and shadow head/tail caching to eliminate
// cross-core cache-line bouncing (false sharing). Verified clean under ThreadSanitizer.
template <typename T, std::size_t Capacity>
class SpscRingBuffer {
public:
    static_assert((Capacity & (Capacity - 1)) == 0 && Capacity >= 2,
                  "SpscRingBuffer Capacity must be a power of 2 >= 2");
    static_assert(std::is_trivially_copyable_v<T>,
                  "SpscRingBuffer element type must be trivially copyable for lock-free hot path");

    static constexpr std::size_t kMask = Capacity - 1;

    SpscRingBuffer() noexcept = default;
    SpscRingBuffer(const SpscRingBuffer&) = delete;
    SpscRingBuffer& operator=(const SpscRingBuffer&) = delete;

    // Producer-only: attempt to enqueue one item without blocking.
    [[nodiscard]] bool try_push(const T& item) noexcept {
        const uint64_t tail = tail_.load(std::memory_order_relaxed);
        if (tail - cached_head_ >= Capacity) {
            cached_head_ = head_.load(std::memory_order_acquire);
            if (tail - cached_head_ >= Capacity) {
                return false;
            }
        }
        slots_[tail & kMask] = item;
        tail_.store(tail + 1, std::memory_order_release);
        return true;
    }

    // Consumer-only: attempt to dequeue one item without blocking.
    [[nodiscard]] bool try_pop(T& out) noexcept {
        const uint64_t head = head_.load(std::memory_order_relaxed);
        if (cached_tail_ == head) {
            cached_tail_ = tail_.load(std::memory_order_acquire);
            if (cached_tail_ == head) {
                return false;
            }
        }
        out = slots_[head & kMask];
        head_.store(head + 1, std::memory_order_release);
        return true;
    }

    [[nodiscard]] std::size_t approx_size() const noexcept {
        const uint64_t h = head_.load(std::memory_order_acquire);
        const uint64_t t = tail_.load(std::memory_order_acquire);
        if (t < h) {
            return 0;
        }
        const uint64_t diff = t - h;
        const uint64_t cap = static_cast<uint64_t>(Capacity);
        return static_cast<std::size_t>(diff > cap ? cap : diff);
    }

    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return Capacity; }

private:
    // Producer-owned cache line
    alignas(kCacheLineSize) std::atomic<uint64_t> tail_{0};
    uint64_t cached_head_{0};

    // Consumer-owned cache line
    alignas(kCacheLineSize) std::atomic<uint64_t> head_{0};
    uint64_t cached_tail_{0};

    // Data ring on separate cache line
    alignas(kCacheLineSize) std::array<T, Capacity> slots_{};
};

// Fixed-size zero-allocation stream frame passed across the lock-free multi-core pipeline.
struct alignas(kCacheLineSize) StreamFrame {
    static constexpr std::size_t kMaxPayload = 256;

    uint64_t seq = 0;
    uint64_t enqueue_ns = 0;
    uint32_t session_id = 0;
    uint16_t len = 0;
    uint8_t plane = 1;  // TurnPlane::Context
    uint8_t end_of_stream = 0;
    std::array<uint8_t, kMaxPayload> data{};
};

}  // namespace laminar
