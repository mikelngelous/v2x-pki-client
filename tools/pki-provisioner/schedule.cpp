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

} // namespace provisioning
