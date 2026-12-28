#include <gtest/gtest.h>

#include "temp_dir.hpp"

#include "pki-provisioner/key_pem.hpp"

#include "v2xpki/crypto_ec.hpp"

#include <filesystem>
#include <fstream>

using namespace v2xpki;
namespace fs = std::filesystem;

static fs::perms mode_of(const fs::path &p) { return fs::status(p).permissions() & fs::perms::all; }

TEST(KeyPem, AtKeyReplacesAWiderFileAsOwnerOnly) {
    test::TempDir dir("v2xpki_key_pem_mode");
    const auto path = dir.path() / "AT.key";
    std::ofstream(path) << "old";
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read |
                              fs::perms::others_read);
    auto kp = crypto::generate_keypair(Curve::NistP256);
    ASSERT_TRUE(kp.has_value());

    ASSERT_TRUE(provisioning::atomic_write_key_pem(path.string(), kp->private_key.to_vector(),
                                                   Curve::NistP256));
    EXPECT_EQ(mode_of(path), fs::perms::owner_read | fs::perms::owner_write);
}
