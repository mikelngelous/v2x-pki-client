// test_trust_list.cpp — unit tests for CCMS trust list decode (CtlFormat).

#include <gtest/gtest.h>

#include "v2xpki/trust_list.hpp"
#include "v2xpki/crypto_ec.hpp"

using namespace v2xpki;

TEST(TrustListTest, Hid8HexUpper) {
    HashedId8 h = {0x74, 0x53, 0x4B, 0x8C, 0x39, 0x47, 0x79, 0xF4};
    EXPECT_EQ(hid8_hex_upper(h), "74534B8C394779F4");

    HashedId8 z = {};
    EXPECT_EQ(hid8_hex_upper(z), "0000000000000000");
}

TEST(TrustListTest, ParseHid8Hex) {
    auto r = parse_hid8_hex("74534B8C394779F4");
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ((*r)[0], 0x74);
    EXPECT_EQ((*r)[7], 0xF4);
    EXPECT_EQ(hid8_hex_upper(*r), "74534B8C394779F4");

    auto r2 = parse_hid8_hex("74534b8c394779f4");
    EXPECT_TRUE(r2.has_value());

    EXPECT_FALSE(parse_hid8_hex("ABCDEF").has_value());
    EXPECT_FALSE(parse_hid8_hex("ZZZZZZZZZZZZZZZZ").has_value());
}

TEST(TrustListTest, TrustTopologyDefaults) {
    TrustTopology topo;
    EXPECT_EQ(topo.ectl_next_update, 0u);
    EXPECT_EQ(topo.ctl_next_update, 0u);
    EXPECT_FALSE(topo.ectl_expired);
    EXPECT_FALSE(topo.ctl_expired);
    EXPECT_FALSE(topo.ectl_signature_verified);
    EXPECT_FALSE(topo.ctl_signature_verified);
}

TEST(TrustListTest, DecodeGarbage) {
    std::vector<uint8_t> empty;
    auto r1 = decode_ectl(empty);
    EXPECT_FALSE(r1.has_value());
    EXPECT_EQ(r1.error(), Error::Decode);

    std::vector<uint8_t> garbage = {0x00, 0x01, 0x02, 0x03};
    auto r2 = decode_ectl(garbage);
    EXPECT_FALSE(r2.has_value());
    EXPECT_EQ(r2.error(), Error::Decode);

    auto r3 = decode_rca_ctl(empty);
    EXPECT_FALSE(r3.has_value());
    EXPECT_EQ(r3.error(), Error::Decode);

    auto r4 = decode_rca_ctl(garbage);
    EXPECT_FALSE(r4.has_value());
    EXPECT_EQ(r4.error(), Error::Decode);
}

class SelectAuthoritiesTest : public ::testing::Test {
protected:
    static CertInfo rca1_, rca2_;
    static KeyPair rca1_kp_, rca2_kp_, sub_kp_;
    static bool pool_ok_;

    static void SetUpTestSuite() {
        auto k1 = crypto::generate_keypair();
        auto k2 = crypto::generate_keypair();
        auto ks = crypto::generate_keypair();
        if (!k1 || !k2 || !ks) return;
        rca1_kp_ = *k1;
        rca2_kp_ = *k2;
        sub_kp_ = *ks;
        auto r1 = cert_utils::build_root_cert("rca1", k1->public_key.to_vector(),
                                              k1->private_key.to_vector());
        auto r2 = cert_utils::build_root_cert("rca2", k2->public_key.to_vector(),
                                              k2->private_key.to_vector());
        if (!r1 || !r2) return;
        rca1_ = *r1;
        rca2_ = *r2;
        pool_ok_ = true;
    }

    static CertInfo issued_by(const std::string& name, const CertInfo& rca, const KeyPair& kp) {
        auto c = cert_utils::build_signed_cert(name, sub_kp_.public_key.to_vector(),
                                               kp.private_key.to_vector(), rca.hashed_id_8, true,
                                               false, rca.cert_bytes.to_vector());
        return c ? *c : CertInfo{};
    }
    static EaInfo ea_under(const CertInfo& rca, const KeyPair& kp, const std::string& url) {
        return {issued_by("ea", rca, kp), "", url};
    }
    static AaInfo aa_under(const CertInfo& rca, const KeyPair& kp, const std::string& url) {
        return {issued_by("aa", rca, kp), url};
    }
};

CertInfo SelectAuthoritiesTest::rca1_;
CertInfo SelectAuthoritiesTest::rca2_;
KeyPair SelectAuthoritiesTest::rca1_kp_;
KeyPair SelectAuthoritiesTest::rca2_kp_;
KeyPair SelectAuthoritiesTest::sub_kp_;
bool SelectAuthoritiesTest::pool_ok_ = false;

TEST_F(SelectAuthoritiesTest, FollowsDeclaredIssuerNotListOrder) {
    ASSERT_TRUE(pool_ok_);
    TrustTopology topo;
    topo.rcas = {rca1_, rca2_};
    topo.eas = {ea_under(rca2_, rca2_kp_, "https://ea2/ec")};
    topo.aas = {aa_under(rca2_, rca2_kp_, "https://aa2/at")};

    auto auth = select_authorities(topo);
    ASSERT_TRUE(auth.has_value());
    EXPECT_EQ(auth->rca.hashed_id_8, rca2_.hashed_id_8);
    EXPECT_EQ(auth->ea.its_access_point, "https://ea2/ec");
    EXPECT_EQ(auth->aa.access_point, "https://aa2/at");
}

TEST_F(SelectAuthoritiesTest, SkipsEaWithoutAaUnderSameRca) {
    ASSERT_TRUE(pool_ok_);
    TrustTopology topo;
    topo.rcas = {rca1_, rca2_};
    topo.eas = {ea_under(rca1_, rca1_kp_, "https://ea1/ec"),
                ea_under(rca2_, rca2_kp_, "https://ea2/ec")};
    topo.aas = {aa_under(rca2_, rca2_kp_, "https://aa2/at")};

    auto auth = select_authorities(topo);
    ASSERT_TRUE(auth.has_value());
    EXPECT_EQ(auth->rca.hashed_id_8, rca2_.hashed_id_8);
    EXPECT_EQ(auth->ea.its_access_point, "https://ea2/ec");
}

TEST_F(SelectAuthoritiesTest, RejectsEaAndAaUnderDifferentRcas) {
    ASSERT_TRUE(pool_ok_);
    TrustTopology topo;
    topo.rcas = {rca1_, rca2_};
    topo.eas = {ea_under(rca2_, rca2_kp_, "https://ea2/ec")};
    topo.aas = {aa_under(rca1_, rca1_kp_, "https://aa1/at")};
    EXPECT_FALSE(select_authorities(topo).has_value());
}

TEST_F(SelectAuthoritiesTest, RejectsIssuerAbsentFromRcaList) {
    ASSERT_TRUE(pool_ok_);
    TrustTopology topo;
    topo.rcas = {rca1_};
    topo.eas = {ea_under(rca2_, rca2_kp_, "https://ea2/ec")};
    topo.aas = {aa_under(rca2_, rca2_kp_, "https://aa2/at")};
    EXPECT_FALSE(select_authorities(topo).has_value());
}

TEST_F(SelectAuthoritiesTest, EmptyTopology) {
    EXPECT_FALSE(select_authorities(TrustTopology{}).has_value());
}

TEST_F(SelectAuthoritiesTest, FindEaFindAaByHashedId8) {
    ASSERT_TRUE(pool_ok_);
    TrustTopology topo;
    topo.rcas = {rca1_, rca2_};
    topo.eas = {ea_under(rca1_, rca1_kp_, "https://ea1/ec"),
                ea_under(rca2_, rca2_kp_, "https://ea2/ec")};
    topo.aas = {aa_under(rca1_, rca1_kp_, "https://aa1/at")};

    EXPECT_EQ(find_ea(topo, topo.eas[1].cert.hashed_id_8), &topo.eas[1]);
    EXPECT_EQ(find_aa(topo, topo.aas[0].cert.hashed_id_8), &topo.aas[0]);
    EXPECT_EQ(find_ea(topo, rca1_.hashed_id_8), nullptr);
    EXPECT_EQ(find_aa(topo, topo.eas[0].cert.hashed_id_8), nullptr);
}
