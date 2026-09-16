#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "v2xpki/sizes.hpp"

namespace v2xpki::cli {

std::string bytes_to_hex(const uint8_t *data, size_t len);
std::string hid8_hex(const HashedId8 &h);
HashedId8 hex_to_hid8(const std::string &hex);
std::string body_to_string(const std::vector<uint8_t> &body);
std::vector<uint8_t> read_file(const std::string &path);
bool write_file(const std::string &path, const std::vector<uint8_t> &data);
HashedId8 compute_hid8(const std::vector<uint8_t> &cert_coer);

struct CertSummary {
    HashedId8 hid8{};
    HashedId8 issuer_hid8{};
    bool self_signed = false;
    std::vector<int64_t> psids;
    size_t size_bytes = 0;
    bool valid = false;
};

CertSummary parse_cert_summary(const std::vector<uint8_t> &coer);
void print_cert_summary(const CertSummary &s, bool json);

} // namespace v2xpki::cli
