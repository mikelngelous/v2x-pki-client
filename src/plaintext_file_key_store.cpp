// !! DEV ONLY — KEYS STORED IN PLAINTEXT ON DISK !!

#include "v2xpki/plaintext_file_key_store.hpp"
#include "v2xpki/sizes.hpp"
#include "v2xpki/static_bytes.hpp"
#include "v2xpki/crypto_ec.hpp"
#include "internal/evp_key.hpp"
#include "internal/openssl_ptr.hpp"

#include <openssl/core_names.h>
#include <openssl/pem.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <memory>

namespace v2xpki {

namespace {

struct FileDeleter {
    void operator()(FILE *f) const {
        if (f) fclose(f);
    }
};
using FilePtr = std::unique_ptr<FILE, FileDeleter>;

// O_CREAT's mode does not reach a file that already exists, hence the fchmod.
FilePtr open_owner_only(const std::filesystem::path &path) {
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return nullptr;
    if (::fchmod(fd, 0600) != 0) {
        ::close(fd);
        return nullptr;
    }
    FILE *f = ::fdopen(fd, "w");
    if (!f) ::close(fd);
    return FilePtr(f);
}

using ssl::EvpPkeyPtr;

std::optional<KeyPair> extract_keypair(EVP_PKEY *pkey);

struct CurveKey {
    Curve curve;
    EvpPkeyPtr pkey;
};

std::optional<CurveKey> build_pkey(const KeyPair &kp) {
    std::array<Curve, 3> candidates{Curve::NistP256, Curve::BrainpoolP256r1,
                                    Curve::BrainpoolP384r1};
    for (auto curve : candidates) {
        if (kp.private_key.size() != scalar_len(curve)) continue;
        auto pkey = ssl::evp_pkey_from_private(kp.private_key.data(), kp.private_key.size(), curve);
        if (!pkey) continue;
        auto derived = extract_keypair(pkey.get());
        if (derived && derived->public_key == kp.public_key)
            return CurveKey{curve, std::move(pkey)};
    }
    return std::nullopt;
}

// Extract KeyPair from EVP_PKEY
std::optional<KeyPair> extract_keypair(EVP_PKEY *pkey) {
    BIGNUM *bn_priv = nullptr;
    if (!EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &bn_priv)) return std::nullopt;
    ssl::BnPtr priv_guard(bn_priv);

    // Determine scalar size from the actual key bits
    int bits = EVP_PKEY_get_bits(pkey);
    size_t slen = (bits > 256) ? kP384ScalarLen : kP256ScalarLen;

    std::vector<uint8_t> priv_bytes(slen);
    BN_bn2binpad(bn_priv, priv_bytes.data(), static_cast<int>(slen));

    size_t pub_len = 0;
    if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &pub_len))
        return std::nullopt;
    std::vector<uint8_t> pub_bytes(pub_len);
    if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, pub_bytes.data(),
                                         pub_bytes.size(), &pub_len))
        return std::nullopt;
    pub_bytes.resize(pub_len);

    auto pub_sb = StaticBytes<kP384PublicKeyLen>::from(pub_bytes);
    auto priv_sb = StaticBytes<kP384ScalarLen>::from(priv_bytes);
    if (!pub_sb || !priv_sb) return std::nullopt;
    return KeyPair{*pub_sb, *priv_sb};
}

}

PlaintextFileKeyStore::PlaintextFileKeyStore(std::filesystem::path keystore_dir)
    : dir_(std::move(keystore_dir)) {
    // No-throw overload: an unusable dir surfaces as nullopt/false on first key access instead.
    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
}

std::filesystem::path PlaintextFileKeyStore::pem_path(const KeyHandle &handle) const {
    return dir_ / (handle.id_str() + ".pem");
}

std::optional<KeyPair> PlaintextFileKeyStore::load_keypair(const KeyHandle &handle) {
    auto path = pem_path(handle);
    FilePtr fp(fopen(path.c_str(), "r"));
    if (!fp) return std::nullopt;

    EVP_PKEY *raw = PEM_read_PrivateKey(fp.get(), nullptr, nullptr, nullptr);
    if (!raw) return std::nullopt;
    EvpPkeyPtr pkey(raw);

    return extract_keypair(pkey.get());
}

bool PlaintextFileKeyStore::store_keypair(const KeyHandle &handle, const KeyPair &kp) {
    auto key = build_pkey(kp);
    if (!key) return false;

    auto fp = open_owner_only(pem_path(handle));
    if (!fp) return false;

    return PEM_write_PrivateKey(fp.get(), key->pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) ==
           1;
}

std::optional<Signature> PlaintextFileKeyStore::sign(const KeyHandle &handle,
                                                     const std::vector<uint8_t> &message) {

    auto kp = load_keypair(handle);
    if (!kp) return std::nullopt;
    auto key = build_pkey(*kp);
    if (!key) return std::nullopt;

    return crypto::ecdsa_sign_digest(kp->private_key.to_vector(),
                                     crypto::hash_for_curve(message, key->curve), key->curve);
}

std::optional<std::vector<uint8_t>> PlaintextFileKeyStore::
    derive_shared_secret(const KeyHandle &handle, const std::vector<uint8_t> &peer_public_key) {

    auto kp = load_keypair(handle);
    if (!kp) return std::nullopt;
    auto key = build_pkey(*kp);
    if (!key) return std::nullopt;

    return crypto::ecdh_derive(kp->private_key.to_vector(), peer_public_key, key->curve);
}

} // namespace v2xpki
