// Which schemes a redirect may lead to.

#pragma once

#include <cctype>
#include <string_view>

namespace v2xpki::http {

// Never another protocol, and never down from https.
inline bool redirect_may_use_http(std::string_view url) {
    constexpr std::string_view kHttp = "http://";
    if (url.size() < kHttp.size()) return false;
    for (size_t i = 0; i < kHttp.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(url[i])) != kHttp[i]) return false;
    return true;
}

} // namespace v2xpki::http
