// Certificate parsing against the real L0 TLM and the roots its ECTL lists.

#include <gtest/gtest.h>

#include "internal/asn_ptr.hpp"
#include "internal/cert_parse.hpp"
#include "internal/coer.hpp"
#include "v2xpki/trust_list.hpp"

extern "C" {
#include "CertificateBase.h"
#include "HashAlgorithm.h"
#include "IssuerIdentifier.h"
#include "PublicVerificationKey.h"
#include "ToBeSignedCertificate.h"
#include "VerificationKeyIndicator.h"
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

constexpr size_t kSelfHashOffset = 4; // preamble, version, type, issuer tag

class CertParseTest : public ::testing::Test {
protected:
    std::vector<uint8_t> tlm = fixture("l0-tlm-8FFE810BDB0D71E6.coer");
    Result<TrustTopology> ectl = decode_ectl(fixture("l0-ectl-8FFE810BDB0D71E6.coer"));

    std::vector<uint8_t> sha256_root() const {
        for (const auto& rca : ectl->rcas)
            if (rca.issuer_hash == SigHash::Sha256) return rca.cert_bytes.to_vector();
        return {};
    }
};

bool valid_with_self_hash(std::vector<uint8_t> cert_coer, long hash) {
    cert_coer.at(kSelfHashOffset) = static_cast<uint8_t>(hash);
    return !cert::from_coer(cert_coer).cert_bytes.empty();
}

std::vector<uint8_t> with_issuer(const std::vector<uint8_t>& cert_coer,
                                 IssuerIdentifier_PR present) {
    auto cert = asn_decode<CertificateBase_t>(asn_DEF_CertificateBase, cert_coer.data(),
                                              cert_coer.size());
    if (!cert || !cert->issuer) return {};
    cert->issuer->present = present;
    return coer::encode(&asn_DEF_CertificateBase, cert.get());
}

std::vector<uint8_t> with_key_choice(const std::vector<uint8_t>& cert_coer,
                                     PublicVerificationKey_PR present) {
    auto cert = asn_decode<CertificateBase_t>(asn_DEF_CertificateBase, cert_coer.data(),
                                              cert_coer.size());
    if (!cert || !cert->toBeSigned || !cert->toBeSigned->verifyKeyIndicator) return {};
    auto* vki = cert->toBeSigned->verifyKeyIndicator;
    if (vki->present != VerificationKeyIndicator_PR_verificationKey) return {};
    vki->choice.verificationKey->present = present;
    return coer::encode(&asn_DEF_CertificateBase, cert.get());
}

} // namespace

TEST_F(CertParseTest, TheSelfSignedTlmParses) {
    ASSERT_EQ(tlm.at(kSelfHashOffset), HashAlgorithm_sha384);
    auto ci = cert::from_coer(tlm);
    EXPECT_FALSE(ci.cert_bytes.empty());
    EXPECT_TRUE(ci.is_self_signed);
    EXPECT_EQ(ci.issuer_hash, SigHash::Sha384);
}

TEST_F(CertParseTest, EveryRootTheL0EctlListsStaysValid) {
    ASSERT_TRUE(ectl.has_value());
    ASSERT_EQ(ectl->rcas.size(), 26u);
    for (const auto& rca : ectl->rcas)
        EXPECT_FALSE(rca.cert_bytes.empty()) << hid8_hex_upper(rca.hashed_id_8);
}

TEST_F(CertParseTest, AnUnrecognisedSelfHashMakesTheCertificateInvalid) {
    ASSERT_TRUE(ectl.has_value());
    const auto root = sha256_root();
    ASSERT_FALSE(root.empty());
    ASSERT_EQ(root.at(kSelfHashOffset), HashAlgorithm_sha256);
    EXPECT_TRUE(valid_with_self_hash(root, HashAlgorithm_sha256));
    EXPECT_FALSE(valid_with_self_hash(root, 0x05));
    EXPECT_FALSE(valid_with_self_hash(root, HashAlgorithm_sm3));
}

TEST_F(CertParseTest, ASelfHashThatDoesNotMatchTheKeyMakesTheCertificateInvalid) {
    EXPECT_FALSE(valid_with_self_hash(tlm, HashAlgorithm_sha256));
}

TEST_F(CertParseTest, AnUnrecognisedIssuerMakesTheCertificateInvalid) {
    const auto subject = fixture("subject-p256-by-bp384r1.coer");
    ASSERT_FALSE(cert::from_coer(with_issuer(subject, IssuerIdentifier_PR_sha384AndDigest))
                     .cert_bytes.empty());
    const auto sm3 = with_issuer(subject, IssuerIdentifier_PR_sm3AndDigest);
    ASSERT_FALSE(sm3.empty());
    EXPECT_TRUE(cert::from_coer(sm3).cert_bytes.empty());
}

TEST_F(CertParseTest, AnUnrecognisedVerificationKeyMakesTheCertificateInvalid) {
    ASSERT_TRUE(ectl.has_value());
    const auto root = sha256_root();
    ASSERT_FALSE(root.empty());
    const auto sm2 = with_key_choice(root, PublicVerificationKey_PR_ecsigSm2);
    ASSERT_FALSE(sm2.empty());
    EXPECT_TRUE(cert::from_coer(sm2).cert_bytes.empty());
}
