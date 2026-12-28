// Waits of the provisioner's daemon mode.

#include <gtest/gtest.h>

#include "pki-provisioner/schedule.hpp"

#include <chrono>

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
