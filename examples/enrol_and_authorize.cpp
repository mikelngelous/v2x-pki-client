// CCMS trust discovery under a pinned root, then one EC and one AT through PkiClient.

#include "v2xpki/crypto_ec.hpp"
#include "v2xpki/facade.hpp"
#include "v2xpki/trust_list.hpp"

#include <cstdio>
#include <iostream>
#include <optional>
#include <string>

using namespace v2xpki;

namespace {

std::string to_hex(const uint8_t* data, size_t len) {
    std::string out;
    char byte[3];
    for (size_t i = 0; i < len; ++i) {
        std::snprintf(byte, sizeof byte, "%02X", data[i]);
        out += byte;
    }
    return out;
}

// TS 102 941 §6.1.2
std::optional<KeyPair> load_or_create(KeyStore& ks, const KeyHandle& handle) {
    auto kp = ks.load_keypair(handle);
    if (kp) return kp;
    kp = crypto::generate_keypair();
    if (!kp || !ks.store_keypair(handle, *kp)) return std::nullopt;
    return kp;
}

std::optional<KeyPair> fresh_key(KeyStore& ks, const KeyHandle& handle, Curve curve) {
    auto kp = crypto::generate_keypair(curve);
    if (!kp || !ks.store_keypair(handle, *kp)) return std::nullopt;
    return kp;
}

int fail(const char* what) {
    std::cerr << "error: " << what << '\n';
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 5) {
        std::cerr << "usage: " << argv[0]
                  << " <cpoc-url> <tlm-hid8> <rca-hid8> <keystore-dir> [its-id]\n";
        return 2;
    }

    PkiClientConfig cfg;
    cfg.tlm_url = argv[1];
    cfg.tlm_hid8 = argv[2];
    cfg.rca_hid8 = argv[3];
    cfg.keystore_dir = argv[4];
    PkiClient client(cfg);

    const auto canonical = *KeyHandle::from("canonical");
    const auto ec_key = *KeyHandle::from("ec");
    const auto at_key = *KeyHandle::from("at");

    auto canonical_kp = load_or_create(client.key_store(), canonical);
    if (!canonical_kp) return fail("canonical key");
    if (argc < 6) {
        const auto& pub = canonical_kp->public_key;
        std::cout << to_hex(pub.data(), pub.size()) << '\n';
        return 0;
    }

    auto topology = client.discover_trust();
    if (!topology) return fail("trust discovery");
    auto authorities = select_authorities(*topology);
    if (!authorities) return fail("no EA/AA under the pinned root");

    auto crl = client.fetch_crl(authorities->rca.hashed_id_8);
    if (!crl) return fail("CRL");

    auto ec_kp = fresh_key(client.key_store(), ec_key, Curve::NistP256);
    if (!ec_kp) return fail("EC key");

    EcRecord ec_rec;
    ec_rec.canonical_public_key = canonical_kp->public_key;
    ec_rec.verification_public_key = ec_kp->public_key;
    ec_rec.ea_hashed_id_8 = authorities->ea.cert.hashed_id_8;
    ec_rec.requested_psids = {ec_request_permission()};
    ec_rec.its_id = argv[5];

    auto ec = client.request_enrolment_credential(canonical, ec_key, ec_rec);
    if (!ec) return fail("enrolment");
    std::cout << "EC " << hid8_hex_upper(ec->hashed_id_8) << '\n';

    auto at_kp = fresh_key(client.key_store(), at_key, ec->curve);
    if (!at_kp) return fail("AT key");

    AtRecord at_rec;
    at_rec.at_public_key = at_kp->public_key;
    at_rec.aa_hashed_id_8 = authorities->aa.cert.hashed_id_8;
    at_rec.ea_hashed_id_8 = authorities->ea.cert.hashed_id_8;
    at_rec.requested_psids = {PsidSspEntry(36), PsidSspEntry(37)};
    at_rec.curve = ec->curve;
    at_rec.privacy = StationPrivacy::WithPrivacy;

    auto at = client.request_authorization_ticket(ec_key, *ec, at_key, at_rec);
    if (!at) return fail("authorization");
    std::cout << "AT " << hid8_hex_upper(at->hashed_id_8) << '\n';
    return 0;
}
