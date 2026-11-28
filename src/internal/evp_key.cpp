#include "evp_key.hpp"
#include "v2xpki/crypto_ec.hpp"

#include <openssl/core_names.h>

#include <array>
#include <vector>

namespace v2xpki::ssl {

namespace {

EvpPkeyPtr pkey_from_params(OSSL_PARAM_BLD *bld, int selection) {
    OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld));
    if (!params) return nullptr;
    EvpPkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!ctx) return nullptr;
    EVP_PKEY *pkey = nullptr;
    bool ok = EVP_PKEY_fromdata_init(ctx.get()) > 0 &&
              EVP_PKEY_fromdata(ctx.get(), &pkey, selection, params.get()) > 0;
    EvpPkeyPtr out(pkey);
    return ok ? std::move(out) : nullptr;
}

} // namespace

EvpPkeyPtr evp_pkey_from_private(const uint8_t *priv, size_t priv_len, Curve curve) {
    auto plen = pubkey_len(curve);
    if (priv_len != scalar_len(curve)) return nullptr;

    EcGroupPtr group(EC_GROUP_new_by_curve_name(crypto::curve_nid(curve)));
    if (!group) return nullptr;
    BnPtr bn_priv(BN_bin2bn(priv, static_cast<int>(priv_len), nullptr));
    if (!bn_priv) return nullptr;
    BnCtxPtr bn_ctx(BN_CTX_new());
    EcPointPtr pub_point(EC_POINT_new(group.get()));
    if (!bn_ctx || !pub_point) return nullptr;
    if (!EC_POINT_mul(group.get(), pub_point.get(), bn_priv.get(), nullptr, nullptr, bn_ctx.get()))
        return nullptr;

    std::array<uint8_t, kP384PublicKeyLen> pub_buf{};
    if (EC_POINT_point2oct(group.get(), pub_point.get(), POINT_CONVERSION_UNCOMPRESSED,
                           pub_buf.data(), plen, bn_ctx.get()) != plen)
        return nullptr;

    OsslParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld) return nullptr;
    OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                    const_cast<char *>(crypto::curve_group_name(curve)), 0);
    OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_PRIV_KEY, bn_priv.get());
    OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pub_buf.data(), plen);
    return pkey_from_params(bld.get(), EVP_PKEY_KEYPAIR);
}

EvpPkeyPtr evp_pkey_from_public(const uint8_t *pub, size_t pub_len, Curve curve) {
    auto plen = pubkey_len(curve);
    bool uncompressed = pub_len == plen && pub[0] == 0x04;
    bool compressed = pub_len == compressed_len(curve) && (pub[0] == 0x02 || pub[0] == 0x03);
    if (!uncompressed && !compressed) return nullptr;

    std::array<uint8_t, kP384PublicKeyLen> pub_buf{};
    if (compressed) {
        EcGroupPtr group(EC_GROUP_new_by_curve_name(crypto::curve_nid(curve)));
        if (!group) return nullptr;
        BnCtxPtr bn_ctx(BN_CTX_new());
        EcPointPtr point(EC_POINT_new(group.get()));
        if (!bn_ctx || !point) return nullptr;
        if (!EC_POINT_oct2point(group.get(), point.get(), pub, pub_len, bn_ctx.get()))
            return nullptr;
        if (EC_POINT_point2oct(group.get(), point.get(), POINT_CONVERSION_UNCOMPRESSED,
                               pub_buf.data(), plen, bn_ctx.get()) != plen)
            return nullptr;
    } else {
        std::copy_n(pub, plen, pub_buf.begin());
    }

    OsslParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld) return nullptr;
    OSSL_PARAM_BLD_push_utf8_string(bld.get(), OSSL_PKEY_PARAM_GROUP_NAME,
                                    const_cast<char *>(crypto::curve_group_name(curve)), 0);
    OSSL_PARAM_BLD_push_octet_string(bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pub_buf.data(), plen);
    return pkey_from_params(bld.get(), EVP_PKEY_PUBLIC_KEY);
}

} // namespace v2xpki::ssl
