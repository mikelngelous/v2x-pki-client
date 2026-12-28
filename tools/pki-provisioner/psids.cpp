#include "pki-provisioner/psids.hpp"

#include <charconv>

namespace provisioning {

std::optional<std::vector<int64_t>> parse_psids(std::string_view list) {
    std::vector<int64_t> psids;
    while (true) {
        const auto comma = list.find(',');
        const auto item = list.substr(0, comma);
        int64_t psid = -1;
        const auto r = std::from_chars(item.data(), item.data() + item.size(), psid);
        if (r.ec != std::errc{} || r.ptr != item.data() + item.size() || psid < 0)
            return std::nullopt;
        psids.push_back(psid);
        if (comma == std::string_view::npos) return psids;
        list.remove_prefix(comma + 1);
    }
}

} // namespace provisioning
