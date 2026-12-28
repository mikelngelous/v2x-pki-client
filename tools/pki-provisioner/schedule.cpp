#include "pki-provisioner/schedule.hpp"

namespace provisioning {

namespace {

constexpr std::chrono::seconds kFirstRetry{60};
constexpr std::chrono::seconds kMaxRetry{3600};

} // namespace

std::chrono::seconds retry_wait(unsigned consecutive_failures, double u) {
    auto base = kFirstRetry;
    for (unsigned i = 1; i < consecutive_failures && base < kMaxRetry; ++i)
        base *= 2;
    if (base > kMaxRetry) base = kMaxRetry;
    const double spread = 0.75 + 0.5 * u;
    return std::chrono::seconds{static_cast<long long>(static_cast<double>(base.count()) * spread)};
}

std::chrono::seconds rotation_wait(std::chrono::seconds at_validity, double ratio, double u) {
    const double latest = static_cast<double>(at_validity.count()) * ratio;
    return std::chrono::seconds{static_cast<long long>(latest * (1.0 - 0.25 * u))};
}

std::optional<std::chrono::seconds> until_rotation(uint32_t start_tai,
                                                   std::chrono::seconds validity, double ratio,
                                                   double u, int64_t now_tai) {
    const int64_t point = static_cast<int64_t>(start_tai) +
                          rotation_wait(validity, ratio, u).count();
    const std::chrono::seconds left{point - now_tai};
    if (left < kFirstRetry) return std::nullopt;
    return left;
}

bool ec_expired(uint32_t start_tai, uint64_t validity_seconds, int64_t now_tai) {
    if (validity_seconds == 0) return true;
    return now_tai >= static_cast<int64_t>(start_tai) + static_cast<int64_t>(validity_seconds);
}

} // namespace provisioning
