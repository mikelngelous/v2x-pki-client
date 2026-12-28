// Waits of the provisioner's daemon mode.

#pragma once

#include <chrono>

namespace provisioning {

// `u` is a uniform draw in [0, 1); it spreads a fleet that started together.
std::chrono::seconds retry_wait(unsigned consecutive_failures, double u);
std::chrono::seconds rotation_wait(std::chrono::seconds at_validity, double ratio, double u);

} // namespace provisioning
