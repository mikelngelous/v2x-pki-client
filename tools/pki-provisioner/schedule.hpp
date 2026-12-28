// Waits of the provisioner's daemon mode.

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>

namespace provisioning {

// `u` is a uniform draw in [0, 1); it spreads a fleet that started together.
std::chrono::seconds retry_wait(unsigned consecutive_failures, double u);
std::chrono::seconds rotation_wait(std::chrono::seconds at_validity, double ratio, double u);

// nullopt under a minute, as for an AT issued already due.
std::optional<std::chrono::seconds> until_rotation(uint32_t start_tai,
                                                   std::chrono::seconds validity, double ratio,
                                                   double u, int64_t now_tai);

// TS 102 941 §6.1.3.0, Figure 2: an expired EC sends the ITS-S back to initial enrolment.
bool ec_expired(uint32_t start_tai, uint64_t validity_seconds, int64_t now_tai);

} // namespace provisioning
