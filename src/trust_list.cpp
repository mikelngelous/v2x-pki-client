// trust_list.cpp — decode ECTL/CTL (CtlFormat) from signed Ieee1609Dot2Data.
// Implements TS 102 941 Annex D trust list decoding for CCMS conformance.
//
// Wire format: Ieee1609Dot2Data(signed) → unsecuredData(Opaque) contains
// COER-encoded EtsiTs102941Data { version, content: EtsiTs102941DataContent }
// where content is certificateTrustListTlm (ECTL) or certificateTrustListRca (CTL),
// each containing CtlFormat.

#include "v2xpki/trust_list.hpp"
#include "v2xpki/sizes.hpp"
#include "v2xpki/static_bytes.hpp"
#include "v2xpki/crypto_ec.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <sstream>

extern "C" {
#include "CertificateBase.h"
#include "CtlFormat.h"
#include "CtlCommand.h"
#include "CtlEntry.h"
#include "RootCaEntry.h"
#include "EaEntry.h"
#include "AaEntry.h"
#include "DcEntry.h"
#include "TlmEntry.h"
#include "EtsiTs103097Certificate.h"
#include "Ieee1609Dot2Data.h"
#include "Ieee1609Dot2Content.h"
#include "SignedData.h"
#include "ToBeSignedData.h"
#include "SignedDataPayload.h"
#include "SignerIdentifier.h"
#include "Signature.h"
#include "EcdsaP256Signature.h"
#include "EccP256CurvePoint.h"
#include "IssuerIdentifier.h"
#include "VerificationKeyIndicator.h"
#include "PublicVerificationKey.h"
#include "BasePublicEncryptionKey.h"
#include "ToBeSignedCertificate.h"
#include "EtsiTs102941MessagesCa_EtsiTs102941Data.h"
#include "EtsiTs102941MessagesCa_EtsiTs102941DataContent.h"
#include "asn_application.h"
}

#include "internal/coer.hpp"
#include "internal/asn_ptr.hpp"
#include "internal/curve_point.hpp"
#include "internal/cert_parse.hpp"
#include "internal/signed_message.hpp"

namespace v2xpki {

namespace {

std::string url_from_ia5(const OCTET_STRING_t *s) {
    if (!s || !s->buf || s->size == 0) return {};
    return {reinterpret_cast<const char *>(s->buf), static_cast<size_t>(s->size)};
}

// --- Certificate conversion ---

// The memory layout is identical (CertificateBase_t).
std::optional<CertInfo> cert_ptr_to_info(const void *cert_void, const std::string &label) {
    if (!cert_void) return std::nullopt;

    auto cert_coer = coer::encode(&asn_DEF_EtsiTs103097Certificate, cert_void);
    if (cert_coer.empty()) return std::nullopt;

    auto ci = cert::from_struct(static_cast<const CertificateBase_t *>(cert_void), cert_coer);
    ci.label = label;
    return ci;
}

// Parse CtlFormat entries into TrustTopology.
void parse_ctl_entries(const CtlFormat_t *ctl, TrustTopology &topo, bool is_ectl) {
    // Store nextUpdate (Time32 = seconds since TAI epoch 2004-01-01).
    uint32_t next_update = static_cast<uint32_t>(ctl->nextUpdate);
    if (is_ectl)
        topo.ectl_next_update = next_update;
    else
        topo.ctl_next_update = next_update;

    // No PkiClientConfig::log at this layer, so flag on TrustTopology and let the caller decide.
    if (next_update > 0) {
        auto now_tai = unix_to_tai_seconds(static_cast<int64_t>(time(nullptr)));
        if (now_tai > static_cast<int64_t>(next_update)) {
            if (is_ectl)
                topo.ectl_expired = true;
            else
                topo.ctl_expired = true;
        }
    }

    if (is_ectl)
        topo.ectl_is_full = ctl->isFullCtl != 0;
    else
        topo.ctl_is_full = ctl->isFullCtl != 0;

    // TODO: delta CTL (delete commands) + link certificates (successorTo).
    for (int i = 0; i < ctl->ctlCommands.list.count; ++i) {
        auto *cmd = ctl->ctlCommands.list.array[i];
        if (!cmd || cmd->present != CtlCommand_PR_add || !cmd->choice.add) continue;

        auto *entry = cmd->choice.add;

        switch (entry->present) {
            case CtlEntry_PR_rca: {
                if (!entry->choice.rca || !entry->choice.rca->selfsignedRootCa) break;
                auto ci = cert_ptr_to_info(entry->choice.rca->selfsignedRootCa, "rca");
                if (ci) topo.rcas.push_back(std::move(*ci));
                break;
            }
            case CtlEntry_PR_ea: {
                auto *ea = entry->choice.ea;
                if (!ea || !ea->eaCertificate) break;
                auto ci = cert_ptr_to_info(ea->eaCertificate, "ea");
                if (!ci) break;
                EaInfo info;
                info.cert = std::move(*ci);
                info.aa_access_point = url_from_ia5(&ea->aaAccessPoint);
                if (ea->itsAccessPoint) info.its_access_point = url_from_ia5(ea->itsAccessPoint);
                topo.eas.push_back(std::move(info));
                break;
            }
            case CtlEntry_PR_aa: {
                auto *aa = entry->choice.aa;
                if (!aa || !aa->aaCertificate) break;
                auto ci = cert_ptr_to_info(aa->aaCertificate, "aa");
                if (!ci) break;
                AaInfo info;
                info.cert = std::move(*ci);
                info.access_point = url_from_ia5(&aa->accessPoint);
                topo.aas.push_back(std::move(info));
                break;
            }
            case CtlEntry_PR_dc: {
                auto *dc = entry->choice.dc;
                if (!dc) break;
                DcInfo info;
                info.url = url_from_ia5(&dc->url);
                for (int j = 0; j < dc->cert.list.count; ++j) {
                    auto *hid8_os = dc->cert.list.array[j];
                    if (hid8_os && hid8_os->buf && hid8_os->size == kHashedId8Len) {
                        HashedId8 h{};
                        std::copy_n(hid8_os->buf, kHashedId8Len, h.begin());
                        info.serves.push_back(h);
                    }
                }
                topo.dcs.push_back(std::move(info));
                break;
            }
            case CtlEntry_PR_tlm: {
                auto *tlm = entry->choice.tlm;
                if (!tlm || !tlm->selfSignedTLMCertificate) break;
                auto ci = cert_ptr_to_info(tlm->selfSignedTLMCertificate, "tlm");
                if (ci) topo.tlm = std::move(*ci);
                break;
            }
            default: break;
        }
    }
}

// Extract CtlFormat from EtsiTs102941Data payload.
// The unsecuredData Opaque contains COER(EtsiTs102941Data { version, content }),
// where content is a CHOICE with certificateTrustListTlm or certificateTrustListRca.
const CtlFormat_t *extract_ctl_from_etsi_data(const EtsiTs102941MessagesCa_EtsiTs102941Data_t *data,
                                              bool is_ectl) {
    if (!data || !data->content) return nullptr;

    using PR = EtsiTs102941MessagesCa_EtsiTs102941DataContent_PR;
    const auto *content = reinterpret_cast<
        const EtsiTs102941MessagesCa_EtsiTs102941DataContent_t *>(data->content);

    if (is_ectl) {
        if (content->present !=
            PR::EtsiTs102941MessagesCa_EtsiTs102941DataContent_PR_certificateTrustListTlm)
            return nullptr;
        // certificateTrustListTlm is struct ToBeSignedTlmCtl* = CtlFormat_t*
        return static_cast<const CtlFormat_t *>(
            static_cast<const void *>(content->choice.certificateTrustListTlm));
    } else {
        if (content->present !=
            PR::EtsiTs102941MessagesCa_EtsiTs102941DataContent_PR_certificateTrustListRca)
            return nullptr;
        return static_cast<const CtlFormat_t *>(
            static_cast<const void *>(content->choice.certificateTrustListRca));
    }
}

Result<TrustTopology> decode_ctl_common(const std::vector<uint8_t> &coer,
                                        const std::vector<uint8_t> &verifier_pubkey,
                                        const std::vector<uint8_t> &signer_cert_coer,
                                        bool is_ectl) {

    auto signed_data = signed_msg::unwrap(coer);
    if (!signed_data) return Error::Decode;

    // Decode the payload as EtsiTs102941Data (version + DataContent CHOICE).
    auto etsi_data = asn_decode_fallback<
        EtsiTs102941MessagesCa_EtsiTs102941Data_t>(asn_DEF_EtsiTs102941MessagesCa_EtsiTs102941Data,
                                                   signed_data->payload_coer.data(),
                                                   signed_data->payload_coer.size());
    if (!etsi_data) return Error::Decode;

    const CtlFormat_t *ctl = extract_ctl_from_etsi_data(etsi_data.get(), is_ectl);
    if (!ctl) {
        return Error::Decode;
    }

    TrustTopology topo;
    parse_ctl_entries(ctl, topo, is_ectl);

    if (!verifier_pubkey.empty() && !signer_cert_coer.empty()) {
        bool verified = signed_msg::verify(*signed_data, verifier_pubkey, signer_cert_coer);
        if (is_ectl)
            topo.ectl_signature_verified = verified;
        else
            topo.ctl_signature_verified = verified;
    }

    return topo;
}

}

// --- Public API ---

Result<TrustTopology> decode_ectl(const std::vector<uint8_t> &coer,
                                  const std::vector<uint8_t> &tlm_pubkey,
                                  const std::vector<uint8_t> &tlm_cert_coer) {
    return decode_ctl_common(coer, tlm_pubkey, tlm_cert_coer, true);
}

Result<TrustTopology> decode_rca_ctl(const std::vector<uint8_t> &coer,
                                     const std::vector<uint8_t> &rca_pubkey,
                                     const std::vector<uint8_t> &rca_cert_coer) {
    return decode_ctl_common(coer, rca_pubkey, rca_cert_coer, false);
}

const CertInfo *find_rca(const TrustTopology &topo, const HashedId8 &hid8) {
    for (const auto &rca : topo.rcas)
        if (rca.hashed_id_8 == hid8) return &rca;
    return nullptr;
}

namespace {

const AaInfo *find_aa_issued_by(const TrustTopology &topo, const HashedId8 &issuer) {
    for (const auto &aa : topo.aas)
        if (aa.cert.issuer_hash_id_8 == issuer && !aa.access_point.empty()) return &aa;
    return nullptr;
}

} // namespace

std::optional<Authorities> select_authorities(const TrustTopology &topo) {
    for (const auto &ea : topo.eas) {
        if (ea.its_access_point.empty()) continue;
        const auto *rca = find_rca(topo, ea.cert.issuer_hash_id_8);
        if (!rca) continue;
        const auto *aa = find_aa_issued_by(topo, ea.cert.issuer_hash_id_8);
        if (!aa) continue;
        return Authorities{*rca, ea, *aa};
    }
    return std::nullopt;
}

const EaInfo *find_ea(const TrustTopology &topo, const HashedId8 &hid8) {
    for (const auto &ea : topo.eas)
        if (ea.cert.hashed_id_8 == hid8) return &ea;
    return nullptr;
}

const AaInfo *find_aa(const TrustTopology &topo, const HashedId8 &hid8) {
    for (const auto &aa : topo.aas)
        if (aa.cert.hashed_id_8 == hid8) return &aa;
    return nullptr;
}

const std::string *ea_request_url(const TrustTopology &topo, const HashedId8 &ea_hid8,
                                  const std::string &configured) {
    if (const auto *ea = find_ea(topo, ea_hid8))
        return ea->its_access_point.empty() ? nullptr : &ea->its_access_point;
    return configured.empty() ? nullptr : &configured;
}

const std::string *aa_request_url(const TrustTopology &topo, const HashedId8 &aa_hid8,
                                  const std::string &configured) {
    if (const auto *aa = find_aa(topo, aa_hid8))
        return aa->access_point.empty() ? nullptr : &aa->access_point;
    return configured.empty() ? nullptr : &configured;
}

std::string hid8_hex_upper(const HashedId8 &hid8) {
    std::ostringstream oss;
    for (auto b : hid8)
        oss << std::hex << std::setfill('0') << std::setw(2) << std::uppercase
            << static_cast<int>(b);
    return oss.str();
}

std::optional<HashedId8> parse_hid8_hex(const std::string &hex) {
    if (hex.size() < 2 * kHashedId8Len) return std::nullopt;
    HashedId8 out{};
    for (size_t i = 0; i < kHashedId8Len; ++i) {
        const char *first = hex.data() + 2 * i;
        auto r = std::from_chars(first, first + 2, out[i], 16);
        if (r.ec != std::errc{} || r.ptr != first + 2) return std::nullopt;
    }
    return out;
}

} // namespace v2xpki
