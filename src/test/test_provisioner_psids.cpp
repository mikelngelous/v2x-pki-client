// PSID list given to the provisioner.

#include <gtest/gtest.h>

#include "pki-provisioner/psids.hpp"

#include <cstdint>
#include <vector>

using provisioning::parse_psids;

TEST(ProvisionerPsids, AListKeepsItsOrder) {
    EXPECT_EQ(parse_psids("36,37,141"), (std::vector<int64_t>{36, 37, 141}));
    EXPECT_EQ(parse_psids("1618"), (std::vector<int64_t>{1618}));
}

TEST(ProvisionerPsids, AnythingButNonNegativeIntegersIsRefused) {
    EXPECT_FALSE(parse_psids(""));
    EXPECT_FALSE(parse_psids("36,"));
    EXPECT_FALSE(parse_psids(",36"));
    EXPECT_FALSE(parse_psids("36,,37"));
    EXPECT_FALSE(parse_psids("36 ,37"));
    EXPECT_FALSE(parse_psids("0x24"));
    EXPECT_FALSE(parse_psids("-36"));
}
