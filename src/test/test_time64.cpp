// Links the codecs only (no OpenSSL), so 32-bit targets can run it.

#include <gtest/gtest.h>

#include "internal/coer.hpp"

#include <array>
#include <cstdint>
#include <cstring>

extern "C" {
#include "Time64.h"
}

using namespace v2xpki;

TEST(Time64, KeepsValuesAbove32Bits) {
    constexpr uint64_t kValue = 5000000000ULL;
    constexpr std::array<uint8_t, 8> kCoer = {0x00, 0x00, 0x00, 0x01, 0x2a, 0x05, 0xf2, 0x00};

    Time64_t t{};
    integer::set(&t, kValue);
    auto encoded = coer::encode(&asn_DEF_Time64, &t);
    ASN_STRUCT_FREE_CONTENTS_ONLY(asn_DEF_Time64, &t);

    ASSERT_EQ(encoded.size(), kCoer.size());
    EXPECT_EQ(std::memcmp(encoded.data(), kCoer.data(), kCoer.size()), 0);

    auto *decoded = static_cast<Time64_t *>(coer::decode(&asn_DEF_Time64, encoded.data(),
                                                         encoded.size()));
    ASSERT_NE(decoded, nullptr);
    uint64_t back = 0;
    EXPECT_EQ(asn_INTEGER2uint64(decoded, &back), 0);
    EXPECT_EQ(back, kValue);
    ASN_STRUCT_FREE(asn_DEF_Time64, decoded);
}
