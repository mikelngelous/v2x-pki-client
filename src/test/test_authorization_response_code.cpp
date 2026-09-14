// AuthorizationResponseCode (TS 102 941 EtsiTs102941TypesAuthorization ENUMERATED, 0..26).

#include <gtest/gtest.h>

#include "v2xpki/sizes.hpp"

using namespace v2xpki;

// Source of truth: asn/EtsiTs102941TypesAuthorization.asn:36-68.
TEST(AuthorizationResponseCode, CoversAllTwentySevenValuesInOrder) {
    struct Entry {
        AuthorizationResponseCode code;
        int ordinal;
        const char* name;
    };
    const Entry entries[] = {
        {AuthorizationResponseCode::Ok, 0, "ok"},
        {AuthorizationResponseCode::ItsAaCantParse, 1, "its-aa-cantparse"},
        {AuthorizationResponseCode::ItsAaBadContentType, 2, "its-aa-badcontenttype"},
        {AuthorizationResponseCode::ItsAaImNotTheRecipient, 3, "its-aa-imnottherecipient"},
        {AuthorizationResponseCode::ItsAaUnknownEncryptionAlgorithm, 4,
         "its-aa-unknownencryptionalgorithm"},
        {AuthorizationResponseCode::ItsAaDecryptionFailed, 5, "its-aa-decryptionfailed"},
        {AuthorizationResponseCode::ItsAaKeysDontMatch, 6, "its-aa-keysdontmatch"},
        {AuthorizationResponseCode::ItsAaIncompleteRequest, 7, "its-aa-incompleterequest"},
        {AuthorizationResponseCode::ItsAaInvalidEncryptionKey, 8, "its-aa-invalidencryptionkey"},
        {AuthorizationResponseCode::ItsAaOutOfSyncRequest, 9, "its-aa-outofsyncrequest"},
        {AuthorizationResponseCode::ItsAaUnknownEa, 10, "its-aa-unknownea"},
        {AuthorizationResponseCode::ItsAaInvalidEa, 11, "its-aa-invalidea"},
        {AuthorizationResponseCode::ItsAaDeniedPermissions, 12, "its-aa-deniedpermissions"},
        {AuthorizationResponseCode::AaEaCantReachEa, 13, "aa-ea-cantreachea"},
        {AuthorizationResponseCode::EaAaCantParse, 14, "ea-aa-cantparse"},
        {AuthorizationResponseCode::EaAaBadContentType, 15, "ea-aa-badcontenttype"},
        {AuthorizationResponseCode::EaAaImNotTheRecipient, 16, "ea-aa-imnottherecipient"},
        {AuthorizationResponseCode::EaAaUnknownEncryptionAlgorithm, 17,
         "ea-aa-unknownencryptionalgorithm"},
        {AuthorizationResponseCode::EaAaDecryptionFailed, 18, "ea-aa-decryptionfailed"},
        {AuthorizationResponseCode::InvalidAa, 19, "invalidaa"},
        {AuthorizationResponseCode::InvalidAaSignature, 20, "invalidaasignature"},
        {AuthorizationResponseCode::WrongEa, 21, "wrongea"},
        {AuthorizationResponseCode::UnknownIts, 22, "unknownits"},
        {AuthorizationResponseCode::InvalidSignature, 23, "invalidsignature"},
        {AuthorizationResponseCode::InvalidEncryptionKey, 24, "invalidencryptionkey"},
        {AuthorizationResponseCode::DeniedPermissions, 25, "deniedpermissions"},
        {AuthorizationResponseCode::DeniedTooManyCerts, 26, "deniedtoomanycerts"},
    };
    for (const auto& e : entries) {
        EXPECT_EQ(static_cast<int>(e.code), e.ordinal) << e.name;
        EXPECT_STREQ(to_string(e.code), e.name);
    }
}
