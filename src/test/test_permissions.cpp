// appPermissions / certIssuePermissions parsing against real EU L0 material (JRC, 2026-08-30).

#include <gtest/gtest.h>

#include "v2xpki/trust_chain.hpp"

#include "internal/asn_ptr.hpp"
#include "internal/cert_parse.hpp"
#include "internal/coer.hpp"

extern "C" {
#include "EtsiTs103097Certificate.h"
#include "CertificateBase.h"
#include "PsidSsp.h"
#include "ServiceSpecificPermissions.h"
}

#include <algorithm>
#include <fstream>

using namespace v2xpki;

namespace {

std::vector<uint8_t> fixture(const std::string& name) {
    std::ifstream ifs(std::string(FIXTURE_DIR) + "/" + name, std::ios::binary);
    return {std::istreambuf_iterator<char>(ifs), std::istreambuf_iterator<char>()};
}

Ssp ssp_of(std::initializer_list<uint8_t> bytes) { return *Ssp::from(std::vector<uint8_t>(bytes)); }

std::vector<uint8_t> cert_with_opaque_ssp(size_t len) {
    auto coer = fixture("subject-p256-by-bp384r1.coer");
    auto* raw = static_cast<CertificateBase_t*>(coer::decode(&asn_DEF_EtsiTs103097Certificate,
                                                             coer.data(), coer.size()));
    if (!raw) return {};
    AsnPtr<CertificateBase_t> cert(asn_DEF_EtsiTs103097Certificate, raw);
    auto* entry = cert->toBeSigned->appPermissions->list.array[0];
    if (!entry->ssp) entry->ssp = asn_calloc<ServiceSpecificPermissions_t>();
    ASN_STRUCT_RESET(asn_DEF_ServiceSpecificPermissions, entry->ssp);
    entry->ssp->present = ServiceSpecificPermissions_PR_opaque;
    std::vector<uint8_t> filler(len, 0xAB);
    octet::set(&entry->ssp->choice.opaque, filler.data(), filler.size());
    return coer::encode(&asn_DEF_EtsiTs103097Certificate, cert.get());
}

bool has_psid(const std::vector<int64_t>& psids, int64_t psid) {
    return std::find(psids.begin(), psids.end(), psid) != psids.end();
}

} // namespace

// 622 = CRL, 624 = CTL: a Root CA signs its own trust lists.
TEST(Permissions, RootCaAppPermissions) {
    auto rca = cert::from_coer(fixture("rca-bp384r1.coer"));
    EXPECT_TRUE(has_permission(rca, 622));
    EXPECT_TRUE(has_permission(rca, 624));
    EXPECT_FALSE(has_permission(rca, 999999));
}

TEST(Permissions, RootCaCertIssuePermissionsAreExplicitNotAll) {
    auto rca = cert::from_coer(fixture("rca-bp384r1.coer"));
    ASSERT_FALSE(rca.cert_issue_permissions.empty());
    for (const auto& g : rca.cert_issue_permissions)
        EXPECT_FALSE(g.all_psids);
    EXPECT_TRUE(issuer_authorizes_psid(rca, 623));
    EXPECT_FALSE(issuer_authorizes_psid(rca, 999999));
}

TEST(Permissions, JrcRootCaDeclaresTwoLevelChainDepth) {
    auto rca = cert::from_coer(fixture("rca-bp384r1.coer"));
    bool found_depth_two = false;
    for (const auto& g : rca.cert_issue_permissions) {
        if (g.min_chain_length == 2 && has_psid(g.psids, 623)) found_depth_two = true;
    }
    EXPECT_TRUE(found_depth_two)
        << "if this regresses, issuer_authorizes_psid's depth-blind membership check "
           "silently disagrees with the certificate that motivated it";
    EXPECT_TRUE(issuer_authorizes_psid(rca, 623));
}

TEST(Permissions, SubjectAppPermissions) {
    auto subject = cert::from_coer(fixture("subject-p256-by-bp384r1.coer"));
    ASSERT_EQ(subject.app_permissions.size(), 1u);
    EXPECT_EQ(subject.app_permissions[0].psid, 623);
}

TEST(Permissions, HasPermissionMatchesSspBytesExactly) {
    CertInfo c;
    c.app_permissions = {{1618, ssp_of({0x01, 0xC0})}};
    EXPECT_TRUE(has_permission(c, 1618));
    EXPECT_TRUE(has_permission(c, 1618, ssp_of({0x01, 0xC0})));
    EXPECT_FALSE(has_permission(c, 1618, ssp_of({0x01, 0xFF})));
    EXPECT_FALSE(has_permission(c, 36));
}

TEST(Permissions, OpaqueSspAtCapIsKept) {
    auto coer = cert_with_opaque_ssp(Ssp::capacity());
    ASSERT_FALSE(coer.empty());
    auto c = cert::from_coer(coer);
    ASSERT_FALSE(c.cert_bytes.empty());
    ASSERT_EQ(c.app_permissions.size(), 1u);
    EXPECT_EQ(c.app_permissions[0].ssp.size(), Ssp::capacity());
}

TEST(Permissions, OpaqueSspBeyondCapFailsTheWholeCertificate) {
    auto coer = cert_with_opaque_ssp(Ssp::capacity() + 1);
    ASSERT_FALSE(coer.empty());
    auto c = cert::from_coer(coer);
    EXPECT_TRUE(c.cert_bytes.empty());
    EXPECT_FALSE(has_permission(c, 623));
}

TEST(Permissions, IssuerAuthorizesAllPsidsWhenSubjectPermissionsIsAll) {
    CertInfo issuer;
    issuer.cert_issue_permissions = {{true, {}, 1, 0}};
    EXPECT_TRUE(issuer_authorizes_psid(issuer, 36));
    EXPECT_TRUE(issuer_authorizes_psid(issuer, 999999));
}

TEST(Permissions, PsidSspEntryAcceptsABarePsid) {
    std::vector<PsidSspEntry> psids = {36, 37};
    EXPECT_EQ(psids[0].psid, 36);
    EXPECT_TRUE(psids[0].ssp.empty());
}

// Fuzzer-found: the OER open-type cleanup dereferenced a NULL specifics, so a
// malformed certificate crashed the decoder before any signature check.
TEST(Permissions, MalformedOpenTypeDoesNotCrashTheDecoder) {
    auto coer = fixture("malformed-open-type.coer");
    ASSERT_EQ(coer.size(), 331u);
    auto c = cert::from_coer(coer);
    EXPECT_TRUE(c.app_permissions.empty());
    EXPECT_FALSE(has_permission(c, kPsidScr));
}
