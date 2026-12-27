// SignedData envelope checks against a real TLM-signed ECTL.

#include <gtest/gtest.h>

#include "internal/cert_parse.hpp"
#include "internal/signed_message.hpp"

extern "C" {
#include "HashAlgorithm.h"
}

#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace v2xpki;

namespace {

std::vector<uint8_t> fixture(const std::string& name) {
    std::ifstream f(std::string(FIXTURE_DIR) + "/" + name, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

constexpr size_t kHashIdOffset = 2; // protocolVersion, signedData tag

class SignedMessageTest : public ::testing::Test {
protected:
    std::vector<uint8_t> ectl = fixture("l0-ectl-8FFE810BDB0D71E6.coer");
    std::vector<uint8_t> tlm = fixture("l0-tlm-8FFE810BDB0D71E6.coer");

    bool verifies(const std::vector<uint8_t>& coer) const {
        auto msg = signed_msg::unwrap(coer);
        if (!msg) return false;
        const auto signer = cert::from_coer(tlm);
        return signed_msg::verify(*msg, signer.public_key.to_vector(), tlm);
    }
};

} // namespace

TEST_F(SignedMessageTest, TheTlmSignedEctlVerifies) {
    ASSERT_EQ(ectl.at(kHashIdOffset), HashAlgorithm_sha384);
    EXPECT_TRUE(verifies(ectl));
}

TEST_F(SignedMessageTest, AnUnrecognisedHashIdMakesTheSpduInvalid) {
    auto patched = ectl;
    patched.at(kHashIdOffset) = 0x05;
    EXPECT_FALSE(verifies(patched));
}

TEST_F(SignedMessageTest, AnUnsupportedHashIdMakesTheSpduInvalid) {
    auto patched = ectl;
    patched.at(kHashIdOffset) = HashAlgorithm_sm3;
    EXPECT_FALSE(verifies(patched));
}

TEST_F(SignedMessageTest, AHashIdThatDoesNotMatchTheSignatureCurveIsInvalid) {
    auto patched = ectl;
    patched.at(kHashIdOffset) = HashAlgorithm_sha256;
    EXPECT_FALSE(verifies(patched));
}
