// PkiClient facade implementation.

#include "v2xpki/facade.hpp"
#include "v2xpki/crypto_ec.hpp"
#include "v2xpki/plaintext_file_key_store.hpp"
#include "v2xpki/trust_list.hpp"
#include "v2xpki/sizes.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <string_view>

extern "C" {
#include "CertificateBase.h"
#include "asn_application.h"
}

#include "internal/coer.hpp"
#include "internal/cert_parse.hpp"

namespace v2xpki {

namespace {

HttpClientConfig http_config(const PkiClientConfig& cfg) {
    HttpClientConfig h{cfg.ca_bundle_path, cfg.timeout, cfg.verify_tls};
    h.max_retries = cfg.http_max_retries;
    h.max_retry_after = cfg.http_max_retry_after;
    return h;
}

Error http_error(int status) { return status == 429 ? Error::RateLimited : Error::HttpStatus; }

std::string hid8_to_hex(const HashedId8& hid8) {
    std::ostringstream oss;
    for (auto b : hid8) {
        oss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(b);
    }
    return oss.str();
}

std::optional<std::string> listed_dc_url(const std::vector<DcInfo>& dcs, const HashedId8& hid8) {
    for (const auto& dc : dcs) {
        for (const auto& served : dc.serves) {
            if (served == hid8) {
                auto url = dc.url;
                if (!url.empty() && url.back() == '/') url.pop_back();
                return url;
            }
        }
    }
    return std::nullopt;
}

class LogLine {
public:
    void append(std::string_view s) {
        auto n = std::min(s.size(), buf_.size() - len_);
        std::copy_n(s.data(), n, buf_.data() + len_);
        len_ += n;
    }
    void append(const char* s) { append(std::string_view(s)); }
    void append(const std::string& s) { append(std::string_view(s)); }
    void append(long long v) {
        std::array<char, 24> digits{};
        auto r = std::to_chars(digits.data(), digits.data() + digits.size(), v);
        append(std::string_view(digits.data(), static_cast<size_t>(r.ptr - digits.data())));
    }
    std::string_view view() const { return {buf_.data(), len_}; }

private:
    std::array<char, 256> buf_{};
    size_t len_ = 0;
};

template <typename... Args> void log(const PkiClientConfig& cfg, Args&&... args) {
    if (!cfg.log) return;
    LogLine line;
    (line.append(std::forward<Args>(args)), ...);
    cfg.log(cfg.log_ctx, line.view());
}

}

// Distinguishes "the caller's trust_dir is missing an anchor" from "the signature is bad".
// Both make validate_chain return false, but they send an integrator to opposite places.
bool issuer_chain_present(const TrustChain& trust, const CertInfo& cert) {
    auto issuer = trust.find_by_hashed_id_8(cert.issuer_hash_id_8);
    if (!issuer) return false;
    if (issuer->is_self_signed) return true;
    return trust.find_by_hashed_id_8(issuer->issuer_hash_id_8).has_value();
}

struct PkiClient::Impl {
    PkiClientConfig config;
    HttpClient http;
    TrustChain trust;
    PlaintextFileKeyStore keystore;
    RevocationStore revocation;
    TrustTopology topology;
    std::optional<EnrolmentResponseCode> last_ec_code;
    std::optional<AuthorizationResponseCode> last_at_code;
    std::optional<int> last_status;
    std::optional<std::chrono::seconds> last_retry;

    Result<HttpResponse> record(Result<HttpResponse> resp) {
        last_status.reset();
        last_retry.reset();
        if (resp) {
            last_status = resp->status_code;
            last_retry = retry_after(*resp);
        }
        return resp;
    }
    Result<HttpResponse> get(const std::string& url) { return record(http.get(url)); }
    Result<HttpResponse> post(const std::string& url, const std::vector<uint8_t>& body) {
        return record(http.post(url, body));
    }

    Impl(const PkiClientConfig& cfg)
        : config(cfg)
        , http(http_config(cfg))
        , keystore(cfg.keystore_dir) {
        trust.set_revocation_store(&revocation);
        if (!cfg.trust_dir.empty()) {
            trust.load_from_directory(cfg.trust_dir);
        }
    }
};

PkiClient::PkiClient(const PkiClientConfig& cfg)
    : impl_(std::make_unique<Impl>(cfg)) {}

PkiClient::~PkiClient() = default;

const TrustChain& PkiClient::trust_chain() const { return impl_->trust; }
KeyStore& PkiClient::key_store() { return impl_->keystore; }

std::optional<EnrolmentResponseCode> PkiClient::last_enrolment_response_code() const {
    return impl_->last_ec_code;
}
std::optional<AuthorizationResponseCode> PkiClient::last_authorization_response_code() const {
    return impl_->last_at_code;
}
std::optional<int> PkiClient::last_http_status() const { return impl_->last_status; }
std::optional<std::chrono::seconds> PkiClient::last_retry_after() const {
    return impl_->last_retry;
}

Result<CertInfo> PkiClient::request_enrolment_credential(const KeyHandle& canonical,
                                                         const KeyHandle& ec_handle,
                                                         const EcRecord& rec) {
    impl_->last_ec_code.reset();

    std::string err;
    if (!validate_ec_record(rec, &err)) return Error::InvalidArgument;

    auto kp = impl_->keystore.load_keypair(canonical);
    if (!kp) return Error::KeyStore;
    auto ec_kp = impl_->keystore.load_keypair(ec_handle);
    if (!ec_kp) return Error::KeyStore;
    if (ec_kp->public_key != rec.verification_public_key) return Error::InvalidArgument;

    auto ea_opt = impl_->trust.find_by_hashed_id_8(rec.ea_hashed_id_8);
    if (!ea_opt) return Error::NotFound;

    auto desc = assemble_ec_request(rec, std::chrono::system_clock::now());
    auto req_result = encode_ec_request(desc, *ea_opt, kp->private_key.to_vector(),
                                        ec_kp->private_key.to_vector());
    if (!req_result) return req_result.error();

    const auto* url = ea_request_url(impl_->topology, rec.ea_hashed_id_8, impl_->config.ea_url);
    if (!url) return Error::NoAccessPoint;
    auto resp = impl_->post(*url, req_result->encoded.to_vector());
    if (!resp) return resp.error();
    if (resp->status_code != 200) return http_error(resp->status_code);

    auto ec_resp = decode_ec_response(resp->body, kp->private_key.to_vector(),
                                      req_result->request_aes_key.to_vector(),
                                      req_result->encoded.to_vector(), *ea_opt);
    if (!ec_resp) return ec_resp.error();
    impl_->last_ec_code = ec_resp->response_code;
    if (ec_resp->response_code != EnrolmentResponseCode::Ok) {
        log(impl_->config, "[enrol] EA rejected: ", to_string(ec_resp->response_code), "\n");
        return Error::Protocol;
    }

    if (!ec_resp->certificate) return Error::Protocol;

    auto ec_cert = *ec_resp->certificate;
    ec_cert.label = "ec";
    if (!crypto::same_point(ec_cert.public_key.to_vector(),
                            rec.verification_public_key.to_vector()))
        return Error::Protocol;
    if (!issuer_chain_present(impl_->trust, ec_cert)) return Error::NotFound;
    if (!impl_->trust.validate_chain(ec_cert)) return Error::SignatureInvalid;
    impl_->trust.add_cert(ec_cert);
    return ec_cert;
}

Result<CertInfo> PkiClient::request_authorization_ticket(const KeyHandle& ec_handle,
                                                         const CertInfo& ec_cert,
                                                         const KeyHandle& at_handle,
                                                         const AtRecord& rec) {
    impl_->last_at_code.reset();

    std::string err;
    if (!validate_at_record(rec, &err)) return Error::InvalidArgument;

    auto kp = impl_->keystore.load_keypair(ec_handle);
    if (!kp) return Error::KeyStore;

    auto aa_opt = impl_->trust.find_by_hashed_id_8(rec.aa_hashed_id_8);
    if (!aa_opt) return Error::NotFound;

    auto ea_opt = impl_->trust.find_by_hashed_id_8(rec.ea_hashed_id_8);
    if (!ea_opt) return Error::NotFound;

    auto at_kp = impl_->keystore.load_keypair(at_handle);
    if (!at_kp) return Error::KeyStore;

    auto desc = assemble_at_request(rec, std::chrono::system_clock::now());
    desc.verification_key = at_kp->public_key;
    auto req_result = encode_at_request(desc, *aa_opt, *ea_opt, ec_cert,
                                        kp->private_key.to_vector(),
                                        at_kp->private_key.to_vector());
    if (!req_result) return req_result.error();

    const auto* url = aa_request_url(impl_->topology, rec.aa_hashed_id_8, impl_->config.aa_url);
    if (!url) return Error::NoAccessPoint;
    auto resp = impl_->post(*url, req_result->encoded.to_vector());
    if (!resp) return resp.error();
    if (resp->status_code != 200) return http_error(resp->status_code);

    auto at_resp = decode_at_response(resp->body, at_kp->private_key.to_vector(),
                                      req_result->request_aes_key.to_vector(),
                                      req_result->encoded.to_vector(), *aa_opt);
    if (!at_resp) return at_resp.error();
    impl_->last_at_code = at_resp->response_code;
    if (at_resp->response_code != AuthorizationResponseCode::Ok) {
        log(impl_->config, "[request-at] AA rejected: ", to_string(at_resp->response_code), "\n");
        return Error::Protocol;
    }

    if (!at_resp->certificate) return Error::Protocol;

    auto at_cert = *at_resp->certificate;
    at_cert.label = "at";
    if (!issuer_chain_present(impl_->trust, at_cert)) return Error::NotFound;
    if (!impl_->trust.validate_chain(at_cert)) return Error::SignatureInvalid;
    impl_->trust.add_cert(at_cert);
    return at_cert;
}

Result<CertInfo> PkiClient::fetch_trust_anchor() {
    auto resp = impl_->get(impl_->config.tlm_url + "/trustanchor");
    if (!resp) return resp.error();
    if (resp->status_code != 200) return http_error(resp->status_code);

    auto ci = cert::from_coer(resp->body);
    if (ci.cert_bytes.empty()) return Error::Decode;
    ci.label = "trustanchor";
    impl_->trust.add_cert(ci);
    return ci;
}

Result<CertInfo> PkiClient::fetch_cert_by_name(const std::string& name) {
    auto resp = impl_->get(impl_->config.tlm_url + "/cert/" + name);
    if (!resp) return resp.error();
    if (resp->status_code != 200) return http_error(resp->status_code);

    auto ci = cert::from_coer(resp->body);
    if (ci.cert_bytes.empty()) return Error::Decode;
    ci.label = name;
    impl_->trust.add_cert(ci);
    return ci;
}

Result<CertInfo> PkiClient::fetch_cert_by_hashed_id_8(const HashedId8& hid8) {
    auto hex = hid8_to_hex(hid8);
    auto resp = impl_->get(impl_->config.tlm_url + "/lookup/" + hex);
    if (!resp) return resp.error();
    if (resp->status_code != 200) return http_error(resp->status_code);

    auto ci = cert::from_coer(resp->body);
    if (ci.cert_bytes.empty()) return Error::Decode;
    ci.label = "lookup_" + hex;
    impl_->trust.add_cert(ci);
    return ci;
}

Result<TrustTopology> PkiClient::discover_trust() {
    std::string base_url = impl_->config.tlm_url;
    std::string tlm_hid8_hex = impl_->config.tlm_hid8;

    std::optional<HashedId8> tlm_pin;
    if (!tlm_hid8_hex.empty()) {
        tlm_pin = parse_hid8_hex(tlm_hid8_hex);
        if (!tlm_pin) return Error::InvalidArgument;
    }
    std::optional<HashedId8> rca_pin;
    if (!impl_->config.rca_hid8.empty()) {
        rca_pin = parse_hid8_hex(impl_->config.rca_hid8);
        if (!rca_pin) return Error::InvalidArgument;
    }

    // Obtain TLM cert and HID8
    CertInfo tlm_cert;
    if (tlm_pin) {
        // Canonical: GET /gettlmcertificate/{TLM_HID8}
        log(impl_->config, "[discover] GET ", base_url, "/gettlmcertificate/", tlm_hid8_hex, "\n");
        auto resp = impl_->get(base_url + "/gettlmcertificate/" + tlm_hid8_hex);
        if (!resp) {
            log(impl_->config, "[discover] failed to fetch TLM cert: ", to_string(resp.error()),
                "\n");
            return resp.error();
        }
        if (resp->status_code != 200) {
            log(impl_->config, "[discover] failed to fetch TLM cert (HTTP ", resp->status_code,
                ")\n");
            return http_error(resp->status_code);
        }
        auto ci = cert::from_coer(resp->body);
        if (ci.cert_bytes.empty()) return Error::Decode;
        if (ci.hashed_id_8 != *tlm_pin) {
            log(impl_->config, "[discover] TLM served is ", hid8_hex_upper(ci.hashed_id_8),
                ", not the pinned ", tlm_hid8_hex, "\n");
            return Error::Protocol;
        }
        ci.label = "tlm";
        tlm_cert = ci;
    } else {
        // Bootstrap: try /tlm endpoint (testbed shortcut) to get TLM cert
        log(impl_->config, "[discover] no --tlm-hid8, bootstrapping via /tlm\n");
        auto resp = impl_->get(base_url + "/tlm");
        if (!resp) {
            log(impl_->config, "[discover] /tlm failed: ", to_string(resp.error()),
                ", cannot bootstrap TLM. Provide --tlm-hid8.\n");
            return resp.error();
        }
        if (resp->status_code != 200) {
            log(impl_->config, "[discover] /tlm failed (HTTP ", resp->status_code,
                "), cannot bootstrap TLM. Provide --tlm-hid8.\n");
            return http_error(resp->status_code);
        }
        auto ci = cert::from_coer(resp->body);
        if (ci.cert_bytes.empty()) return Error::Decode;
        ci.label = "tlm";
        tlm_cert = ci;
        tlm_hid8_hex = hid8_hex_upper(tlm_cert.hashed_id_8);
        log(impl_->config, "[discover] TLM HID8 bootstrapped: ", tlm_hid8_hex, "\n");
    }

    impl_->trust.add_cert(tlm_cert);

    // Fetch ECTL via canonical GET /getectl/{TLM_HID8}
    log(impl_->config, "[discover] GET ", base_url, "/getectl/", tlm_hid8_hex, "\n");
    auto ectl_resp = impl_->get(base_url + "/getectl/" + tlm_hid8_hex);
    if (!ectl_resp) {
        log(impl_->config, "[discover] ECTL fetch failed: ", to_string(ectl_resp.error()), "\n");
        return ectl_resp.error();
    }
    if (ectl_resp->status_code != 200) {
        log(impl_->config, "[discover] ECTL fetch failed (HTTP ", ectl_resp->status_code, ")\n");
        return http_error(ectl_resp->status_code);
    }

    auto ectl_topo = decode_ectl(ectl_resp->body, tlm_cert.public_key.to_vector(),
                                 tlm_cert.cert_bytes.to_vector());
    if (!ectl_topo) {
        log(impl_->config, "[discover] ECTL decode failed\n");
        return ectl_topo.error();
    }
    if (!ectl_topo->ectl_signature_verified) {
        log(impl_->config,
            "[discover] ECTL signature verification failed — refusing to trust it\n");
        return Error::SignatureInvalid;
    }

    TrustTopology result = *ectl_topo;
    result.tlm = tlm_cert;

    for (auto& rca : result.rcas)
        impl_->trust.add_cert(rca);

    if (rca_pin && !find_rca(result, *rca_pin)) {
        log(impl_->config, "[discover] RCA ", impl_->config.rca_hid8, " is not in the ECTL\n");
        return Error::NotFound;
    }

    // For each RCA, find its DC URL and fetch the RCA CTL
    result.ctl_signature_verified = true; // AND identity; will &= per RCA
    result.ctl_is_full = true;
    result.ctl_next_update = 0;
    result.ctl_expired = false;
    for (auto& rca : result.rcas) {
        if (rca_pin && rca.hashed_id_8 != *rca_pin) continue;
        auto listed = listed_dc_url(result.dcs, rca.hashed_id_8);
        auto rca_hid8_hex = hid8_hex_upper(rca.hashed_id_8);
        if (rca_pin && !listed) {
            log(impl_->config, "[discover] the ECTL lists no DC for RCA ", rca_hid8_hex, "\n");
            return Error::NotFound;
        }
        const std::string& dc_url = listed ? *listed : base_url;
        log(impl_->config, "[discover] GET ", dc_url, "/getctl/", rca_hid8_hex, "\n");
        auto ctl_resp = impl_->http
                            .get(std::string(dc_url).append("/getctl/").append(rca_hid8_hex));
        if (!ctl_resp || ctl_resp->status_code != 200) {
            log(impl_->config, "[discover] CTL fetch failed for RCA ", rca_hid8_hex, " (HTTP ",
                (ctl_resp ? ctl_resp->status_code : 0), ")\n");
            result.ctl_complete = false;
            continue;
        }

        auto ctl_topo = decode_rca_ctl(ctl_resp->body, rca.public_key.to_vector(),
                                       rca.cert_bytes.to_vector());
        if (!ctl_topo) {
            log(impl_->config, "[discover] CTL decode failed for RCA ", rca_hid8_hex, "\n");
            result.ctl_signature_verified = false;
            result.ctl_complete = false;
            continue;
        }
        if (!ctl_topo->ctl_signature_verified) {
            log(impl_->config, "[discover] CTL signature verification failed for RCA ",
                rca_hid8_hex, " — skipping its EA/AA/DC\n");
            result.ctl_signature_verified = false;
            result.ctl_complete = false;
            continue;
        }

        for (const auto& ea : ctl_topo->eas) {
            impl_->trust.add_cert(ea.cert);
            result.eas.push_back(ea);
        }
        for (const auto& aa : ctl_topo->aas) {
            impl_->trust.add_cert(aa.cert);
            result.aas.push_back(aa);
        }
        for (const auto& dc : ctl_topo->dcs)
            result.dcs.push_back(dc);

        result.ctl_is_full = result.ctl_is_full && ctl_topo->ctl_is_full;
        result.ctl_expired = result.ctl_expired || ctl_topo->ctl_expired;
        if (ctl_topo->ctl_next_update > 0 &&
            (result.ctl_next_update == 0 || ctl_topo->ctl_next_update < result.ctl_next_update)) {
            result.ctl_next_update = ctl_topo->ctl_next_update;
        }
    }

    if (!result.ctl_signature_verified) {
        log(impl_->config, "[discover] one or more RCA CTLs failed signature verification\n");
        return Error::SignatureInvalid;
    }

    impl_->topology = result;
    return result;
}

Result<CrlContents> PkiClient::fetch_crl(const HashedId8& rca_hid8) {
    auto hex = hid8_hex_upper(rca_hid8);
    auto listed = listed_dc_url(impl_->topology.dcs, rca_hid8);
    if (!listed && !impl_->config.rca_hid8.empty()) return Error::NotFound;
    const std::string& dc_url = listed ? *listed : impl_->config.tlm_url;

    auto resp = impl_->get(dc_url + "/getcrl/" + hex);
    if (!resp) return resp.error();
    if (resp->status_code != 200) return http_error(resp->status_code);

    auto rca = impl_->trust.find_by_hashed_id_8(rca_hid8);
    if (!rca) return Error::NotFound;

    auto crl = decode_crl(resp->body, rca->public_key.to_vector(), rca->cert_bytes.to_vector());
    if (!crl) return crl.error();

    if (!impl_->revocation.apply(*crl)) return Error::Protocol; // stale CRL
    return *crl;
}

} // namespace v2xpki
