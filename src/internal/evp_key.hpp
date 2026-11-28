// EVP_PKEY construction from raw EC key material.

#pragma once

#include "v2xpki/sizes.hpp"
#include "openssl_ptr.hpp"

#include <cstddef>
#include <cstdint>

namespace v2xpki::ssl {

EvpPkeyPtr evp_pkey_from_private(const uint8_t *priv, size_t priv_len, Curve curve);
EvpPkeyPtr evp_pkey_from_public(const uint8_t *pub, size_t pub_len, Curve curve);

} // namespace v2xpki::ssl
