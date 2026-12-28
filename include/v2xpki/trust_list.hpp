#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "v2xpki/result.hpp"
#include "v2xpki/trust_chain.hpp"

namespace v2xpki {

struct EaInfo {
    CertInfo cert;
    std::string aa_access_point;
    std::string its_access_point;
};

struct AaInfo {
    CertInfo cert;
    std::string access_point;
};

struct DcInfo {
    std::string url;
    std::vector<HashedId8> serves;
};

struct TrustTopology {
    std::optional<CertInfo> tlm;
    std::vector<CertInfo> rcas;
    std::vector<EaInfo> eas;
    std::vector<AaInfo> aas;
    std::vector<DcInfo> dcs;
    bool ectl_signature_verified = false;
    bool ctl_signature_verified = false;
    uint32_t ectl_next_update = 0;
    uint32_t ctl_next_update = 0;
    bool ectl_expired = false;
    bool ctl_expired = false;
    // TS 102 941 §6.3.4: only a FullCtl lists every trustable entry.
    bool ectl_is_full = false;
    bool ctl_is_full = false;
    // False if any RCA's CTL failed to fetch or verify.
    bool ctl_complete = true;
};

struct Authorities {
    CertInfo rca;
    EaInfo ea;
    AaInfo aa;
};

// TS 102 941 §6.3.6: the chain is built "only based on declared issuer component".
std::optional<Authorities> select_authorities(const TrustTopology& topo);

const CertInfo* find_rca(const TrustTopology& topo, const HashedId8& hid8);
const EaInfo* find_ea(const TrustTopology& topo, const HashedId8& hid8);
const AaInfo* find_aa(const TrustTopology& topo, const HashedId8& hid8);

// TS 102 941 §6.1.2: nullptr if listed without one; `configured` only for unlisted.
const std::string* ea_request_url(const TrustTopology& topo, const HashedId8& ea_hid8,
                                  const std::string& configured);
const std::string* aa_request_url(const TrustTopology& topo, const HashedId8& aa_hid8,
                                  const std::string& configured);

// Verifies the TLM signature when tlm_pubkey/tlm_cert_coer are given.
Result<TrustTopology> decode_ectl(const std::vector<uint8_t>& coer,
                                  const std::vector<uint8_t>& tlm_pubkey = {},
                                  const std::vector<uint8_t>& tlm_cert_coer = {});

// Verifies the RCA signature when rca_pubkey/rca_cert_coer are given.
Result<TrustTopology> decode_rca_ctl(const std::vector<uint8_t>& coer,
                                     const std::vector<uint8_t>& rca_pubkey = {},
                                     const std::vector<uint8_t>& rca_cert_coer = {});

std::string hid8_hex_upper(const HashedId8& hid8);

// 16 hex chars, case-insensitive.
std::optional<HashedId8> parse_hid8_hex(const std::string& hex);

} // namespace v2xpki
