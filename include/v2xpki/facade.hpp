#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "v2xpki/at_request.hpp"
#include "v2xpki/ec_request.hpp"
#include "v2xpki/http_client.hpp"
#include "v2xpki/key_store.hpp"
#include "v2xpki/result.hpp"
#include "v2xpki/trust_chain.hpp"
#include "v2xpki/revocation.hpp"
#include "v2xpki/trust_list.hpp"

namespace v2xpki {

using LogFn = void (*)(void* ctx, std::string_view msg);

struct PkiClientConfig {
    std::string ea_url;
    std::string aa_url;
    std::string tlm_url;
    std::string ma_url; // TODO: misbehaviour reporting (TS 103 759)
    std::string ca_bundle_path;
    std::string trust_dir;
    std::string keystore_dir;
    std::string tlm_hid8; // pinned TLM HashedId8 (uppercase hex)
    std::string rca_hid8; // TS 102 941 §6.1.2
    std::chrono::seconds timeout{30};
    bool verify_tls = true;
    unsigned http_max_retries = 2;
    std::chrono::seconds http_max_retry_after{5};
    LogFn log = nullptr; // discovery/rejection diagnostics
    void* log_ctx = nullptr;
};

class PkiClient {
public:
    explicit PkiClient(const PkiClientConfig& cfg);
    ~PkiClient();

    PkiClient(const PkiClient&) = delete;
    PkiClient& operator=(const PkiClient&) = delete;

    // --- PKI operations ---

    // Request Enrolment Credential (EC) from EA
    // ec_handle: new verification keypair, already stored.
    Result<CertInfo> request_enrolment_credential(const KeyHandle& canonical,
                                                  const KeyHandle& ec_handle, const EcRecord& rec);

    // Request Authorization Ticket (AT) from AA.
    // ec_cert must be the real EC cert (with cert_bytes and hashed_id_8).
    // at_handle must already hold a keypair (caller stores it first, matching rec.curve).
    Result<CertInfo> request_authorization_ticket(const KeyHandle& ec_handle,
                                                  const CertInfo& ec_cert,
                                                  const KeyHandle& at_handle, const AtRecord& rec);

    // --- Discovery ---

    // GET /trustanchor → RCA cert COER
    Result<CertInfo> fetch_trust_anchor();

    // GET /cert/{name} → cert COER
    Result<CertInfo> fetch_cert_by_name(const std::string& name);

    // GET /lookup/{hid8} → cert COER
    Result<CertInfo> fetch_cert_by_hashed_id_8(const HashedId8& hid8);

    // --- CCMS trust discovery (TS 102 941 Annex D + CPOC v3.2) ---

    // TLM -> ECTL -> CTL -> EA/AA. Requests then use the access point of the EA/AA they name.
    Result<TrustTopology> discover_trust();

    // Entries are HashedId8 of CA certificates, not certificates.
    Result<CrlContents> fetch_crl(const HashedId8& rca_hid8);

    // --- Accessors ---
    const TrustChain& trust_chain() const;
    KeyStore& key_store();

    // Lets an Error::Protocol be told apart as transient or permanent (TS 102 941 Annex A).
    // Empty when the last request produced no decodable reply.
    std::optional<EnrolmentResponseCode> last_enrolment_response_code() const;
    std::optional<AuthorizationResponseCode> last_authorization_response_code() const;

    std::optional<int> last_http_status() const;
    std::optional<std::chrono::seconds> last_retry_after() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace v2xpki
