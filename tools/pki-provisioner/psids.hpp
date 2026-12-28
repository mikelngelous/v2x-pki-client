// PSID list given on the command line.

#pragma once

#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

namespace provisioning {

// "36,37,141"; nullopt on an empty list or anything that is not a non-negative integer.
std::optional<std::vector<int64_t>> parse_psids(std::string_view list);

} // namespace provisioning
