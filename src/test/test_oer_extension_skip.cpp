#include <gtest/gtest.h>

#include <array>
#include <cstdint>

extern "C" {
#include "HeaderInfo.h"
}

TEST(OerExtensionSkip, ConsumesTheWholeUnknownAddition) {
    // HeaderInfo, psid 35, a fifth extension addition (unknown here) carrying 3 octets.
    constexpr std::array<uint8_t, 10> kCoer = {0x80, 0x01, 0x23, 0x02, 0x03,
                                               0x08, 0x03, 0xaa, 0xbb, 0xcc};

    void *decoded = nullptr;
    const asn_dec_rval_t rv = asn_decode(nullptr, ATS_CANONICAL_OER, &asn_DEF_HeaderInfo, &decoded,
                                         kCoer.data(), kCoer.size());
    ASN_STRUCT_FREE(asn_DEF_HeaderInfo, decoded);

    EXPECT_EQ(rv.code, RC_OK);
    EXPECT_EQ(rv.consumed, kCoer.size());
}
