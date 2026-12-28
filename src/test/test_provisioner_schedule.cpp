// Waits of the provisioner's daemon mode.

#include <gtest/gtest.h>

#include "pki-provisioner/schedule.hpp"

#include <chrono>
#include <cstdint>

using provisioning::retry_wait;
using provisioning::rotation_wait;
using std::chrono::hours;
using std::chrono::seconds;

constexpr double kLowest = 0.0;
constexpr double kMiddle = 0.5;
constexpr double kHighest = 0.999999;

TEST(ProvisionerSchedule, TheFirstRetryWaitsAboutAMinute) {
    EXPECT_EQ(retry_wait(1, kMiddle), seconds{60});
    EXPECT_EQ(retry_wait(1, kLowest), seconds{45});
    EXPECT_LT(retry_wait(1, kHighest), seconds{75});
}

TEST(ProvisionerSchedule, EachFailureInARowDoublesTheWaitUpToAnHour) {
    EXPECT_EQ(retry_wait(2, kMiddle), seconds{120});
    EXPECT_EQ(retry_wait(3, kMiddle), seconds{240});
    EXPECT_EQ(retry_wait(7, kMiddle), seconds{3600});
    EXPECT_EQ(retry_wait(1000, kMiddle), seconds{3600});
}

TEST(ProvisionerSchedule, RetriesOfAFleetThatFailedTogetherSpreadOut) {
    EXPECT_GE(retry_wait(5, kHighest) - retry_wait(5, kLowest), seconds{450});
}

TEST(ProvisionerSchedule, RotationSpreadsOutButIsNeverLate) {
    const seconds latest{static_cast<long long>(168 * 3600 * 0.8)};
    EXPECT_EQ(rotation_wait(hours{168}, 0.8, kLowest), latest);
    EXPECT_LE(rotation_wait(hours{168}, 0.8, kHighest), latest);
    EXPECT_GE(rotation_wait(hours{168}, 0.8, kHighest), latest * 3 / 4);
    EXPECT_LT(rotation_wait(hours{168}, 0.8, kMiddle), latest);
}

constexpr int64_t kNowTai = 600000000;

TEST(ProvisionerSchedule, RotationCountsFromTheIssuedStart) {
    const auto start = static_cast<uint32_t>(kNowTai);
    EXPECT_EQ(provisioning::until_rotation(start, hours{168}, 0.8, kLowest, kNowTai),
              seconds{static_cast<long long>(168 * 3600 * 0.8)});
    EXPECT_EQ(provisioning::until_rotation(start - 36000, hours{168}, 0.8, kLowest, kNowTai),
              seconds{static_cast<long long>(168 * 3600 * 0.8) - 36000});
}

TEST(ProvisionerSchedule, RotationFollowsTheIssuedValidity) {
    const auto start = static_cast<uint32_t>(kNowTai);
    EXPECT_EQ(provisioning::until_rotation(start, hours{24}, 0.8, kLowest, kNowTai),
              seconds{static_cast<long long>(24 * 3600 * 0.8)});
}

TEST(ProvisionerSchedule, AnAtIssuedAtItsRotationPointIsNotScheduled) {
    const auto start = static_cast<uint32_t>(kNowTai - 24 * 3600);
    EXPECT_FALSE(provisioning::until_rotation(start, hours{24}, 0.8, kLowest, kNowTai));
    const auto almost = static_cast<uint32_t>(kNowTai - static_cast<int64_t>(24 * 3600 * 0.8) + 30);
    EXPECT_FALSE(provisioning::until_rotation(almost, hours{24}, 0.8, kLowest, kNowTai));
}

TEST(ProvisionerSchedule, AnEcIsExpiredFromTheEndOfItsValidity) {
    const auto start = static_cast<uint32_t>(kNowTai - 30 * 24 * 3600);
    EXPECT_FALSE(provisioning::ec_expired(start, 30 * 24 * 3600 + 1, kNowTai));
    EXPECT_TRUE(provisioning::ec_expired(start, 30 * 24 * 3600, kNowTai));
    EXPECT_TRUE(provisioning::ec_expired(start, 30 * 24 * 3600 - 1, kNowTai));
}

TEST(ProvisionerSchedule, AnEcWithoutAUsableValidityIsExpired) {
    EXPECT_TRUE(provisioning::ec_expired(static_cast<uint32_t>(kNowTai), 0, kNowTai));
}
