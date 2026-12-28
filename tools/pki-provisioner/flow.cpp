// Provisioning flow: CCMS trust discovery, EC enrolment, AT rotation.

#include "flow.hpp"

#include "key_pem.hpp"

#include "v2xpki/at_request.hpp"
#include "v2xpki/crypto_ec.hpp"
#include "v2xpki/ec_request.hpp"
#include "v2xpki/facade.hpp"
#include "v2xpki/sizes.hpp"
#include "v2xpki/trust_list.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>

using namespace v2xpki;

namespace {

HashedId8 hid8_of(const std::vector<uint8_t>& cert_bytes) {
    auto hash = crypto::hash_sha256(cert_bytes);
    HashedId8 hid8{};
    std::copy_n(hash.end() - kHashedId8Len, kHashedId8Len, hid8.begin());
    return hid8;
}

// PKI rejection bodies are JSON; print only when the payload is text.
void log_text_body(const std::vector<uint8_t>& body) {
    if (body.empty()) return;
    for (auto b : body)
        if (b < 9 || (b > 13 && b < 32)) return;
    fprintf(stderr, "[pki-provisioner] Body: %s\n", std::string(body.begin(), body.end()).c_str());
}

bool is_listed(const std::vector<HashedId8>& list, const HashedId8& hid8) {
    return std::find(list.begin(), list.end(), hid8) != list.end();
}

} // namespace

namespace provisioning {

std::optional<TrustAnchors> discover(const std::string& cpoc_url, const std::string& tlm_hid8,
                                     const std::string& rca_hid8, const std::string& work_dir) {
    PkiClientConfig cfg;
    cfg.tlm_url = cpoc_url;
    cfg.tlm_hid8 = tlm_hid8;
    cfg.rca_hid8 = rca_hid8;
    cfg.keystore_dir = work_dir;
    cfg.timeout = std::chrono::seconds{30};
    cfg.verify_tls = true;

    PkiClient client(cfg);
    auto topo = client.discover_trust();
    if (!topo) {
        fprintf(stderr, "[pki-provisioner] FATAL: trust discovery failed: %s\n",
                to_string(topo.error()));
        return std::nullopt;
    }
    if (!topo->ectl_signature_verified || !topo->ctl_signature_verified) {
        fprintf(stderr, "[pki-provisioner] FATAL: trust signatures unverified (ECTL %s, CTL %s)\n",
                topo->ectl_signature_verified ? "ok" : "FAIL",
                topo->ctl_signature_verified ? "ok" : "FAIL");
        return std::nullopt;
    }
    auto auth = select_authorities(*topo);
    if (!auth) {
        fprintf(stderr,
                "[pki-provisioner] FATAL: no reachable EA/AA pair under a listed RCA "
                "(EA %zu, AA %zu, RCA %zu)\n",
                topo->eas.size(), topo->aas.size(), topo->rcas.size());
        return std::nullopt;
    }

    auto crl = client.fetch_crl(auth->rca.hashed_id_8);
    if (!crl) {
        fprintf(stderr, "[pki-provisioner] FATAL: CRL of RCA %s: %s\n",
                hex8(auth->rca.hashed_id_8).c_str(), to_string(crl.error()));
        return std::nullopt;
    }
    if (is_listed(crl->revoked, auth->ea.cert.hashed_id_8) ||
        is_listed(crl->revoked, auth->aa.cert.hashed_id_8)) {
        fprintf(stderr, "[pki-provisioner] FATAL: the RCA's CRL revokes the EA or the AA\n");
        return std::nullopt;
    }
    printf("[pki-provisioner] CRL verified (%zu revoked)\n", crl->revoked.size());

    TrustAnchors ta;
    ta.ea = auth->ea.cert;
    ta.aa = auth->aa.cert;
    ta.rca = auth->rca;
    ta.ec_url = auth->ea.its_access_point;
    ta.at_url = auth->aa.access_point;

    if (ta.ea.encryption_key.empty() || ta.aa.encryption_key.empty()) {
        fprintf(stderr, "[pki-provisioner] FATAL: EA/AA cert has no encryption key\n");
        return std::nullopt;
    }

    printf("[pki-provisioner] Trust discovered (ECTL + CTL verified)\n");
    printf("[pki-provisioner] EA HID8: %s  -> %s\n", hex8(ta.ea.hashed_id_8).c_str(),
           ta.ec_url.c_str());
    printf("[pki-provisioner] AA HID8: %s  -> %s\n", hex8(ta.aa.hashed_id_8).c_str(),
           ta.at_url.c_str());
    printf("[pki-provisioner] RCA HID8: %s\n", hex8(ta.rca.hashed_id_8).c_str());
    return ta;
}

bool write_anchors(const TrustAnchors& ta, const std::string& output_dir, WireDump& dump) {
    if (!atomic_write(output_dir + "/AA.coer", ta.aa.cert_bytes.to_vector())) {
        fprintf(stderr, "[pki-provisioner] FATAL: cannot write AA.coer\n");
        return false;
    }
    printf("[pki-provisioner] Wrote AA.coer (%zuB)\n", ta.aa.cert_bytes.size());

    if (!atomic_write(output_dir + "/RCA.coer", ta.rca.cert_bytes.to_vector())) {
        fprintf(stderr, "[pki-provisioner] FATAL: cannot write RCA.coer\n");
        return false;
    }
    dump.record("ea_cert", "static", ta.ea.cert_bytes.to_vector());
    dump.record("aa_cert", "static", ta.aa.cert_bytes.to_vector());
    dump.record("rca_cert", "static", ta.rca.cert_bytes.to_vector());
    dump.meta("ea_hashed_id_8", hex8(ta.ea.hashed_id_8));
    dump.meta("aa_hashed_id_8", hex8(ta.aa.hashed_id_8));
    dump.meta("rca_hashed_id_8", hex8(ta.rca.hashed_id_8));

    printf("[pki-provisioner] Wrote RCA.coer (%zuB)\n", ta.rca.cert_bytes.size());
    return true;
}

namespace {

// libcurl preserves the server's casing, so match case-insensitively.
std::string header_of(const HttpResponse& r, const std::string& name) {
    for (const auto& [k, v] : r.headers) {
        std::string lower;
        for (char c : k)
            lower += static_cast<char>(tolower(c));
        if (lower == name) return v;
    }
    return {};
}

} // namespace

std::optional<EnrolledEc> enrol_ec(HttpClient& http, const TrustAnchors& ta,
                                   const KeyPair& canonical, const std::string& its_id,
                                   int64_t validity_days, WireDump& dump, Curve curve) {
    auto ec_kp = crypto::generate_keypair(curve);
    if (!ec_kp) {
        fprintf(stderr, "[pki-provisioner] FATAL: EC keygen failed\n");
        return std::nullopt;
    }

    EcRecord rec;
    if (!its_id.empty()) rec.its_id = its_id;
    rec.canonical_public_key = canonical.public_key;
    rec.verification_public_key = ec_kp->public_key;
    rec.ea_hashed_id_8 = ta.ea.hashed_id_8;
    rec.requested_psids = {ec_request_permission()};
    rec.validity_period_days = validity_days;
    rec.curve = curve;

    auto desc = assemble_ec_request(rec, std::chrono::system_clock::now());
    auto req = encode_ec_request(desc, ta.ea, canonical.private_key.to_vector(),
                                 ec_kp->private_key.to_vector());
    if (!req) {
        fprintf(stderr, "[pki-provisioner] FATAL: encode_ec_request: %s\n", to_string(req.error()));
        return std::nullopt;
    }
    printf("[pki-provisioner] EC request: %zuB\n", req->encoded.size());
    dump.record("ec_request", "sent", req->encoded.to_vector(),
                "exact bytes POSTed; requestHash = leftmost 16 octets of this sha256", 0,
                "application/x-its-request");

    auto http_resp = http.post(ta.ec_url, req->encoded.to_vector());
    if (!http_resp) {
        fprintf(stderr, "[pki-provisioner] FATAL: POST EC: %s\n", to_string(http_resp.error()));
        return std::nullopt;
    }
    printf("[pki-provisioner] EC HTTP status: %d\n", http_resp->status_code);
    if (http_resp->status_code != 200) {
        fprintf(stderr, "[pki-provisioner] FATAL: EC enrollment failed (HTTP %d)\n",
                http_resp->status_code);
        log_text_body(http_resp->body);
        return std::nullopt;
    }

    dump.record_key("ec_request_aes_key", req->request_aes_key.to_vector(),
                    "AES-128 key of the EC request; the response reuses it as PSK");
    dump.record_key("canonical_private_key", canonical.private_key.to_vector(),
                    "station canonical private key (SEC1 scalar), signs the outer envelope");
    dump.record_key("ec_private_key", ec_kp->private_key.to_vector(),
                    "new verification key certified by the EC (SEC1 scalar), signs the PoP");
    dump.record("ec_response", "received", http_resp->body,
                "outer-encrypted; the inner PDU needs the per-request AES key, not dumped",
                http_resp->status_code, header_of(*http_resp, "content-type"));

    auto resp = decode_ec_response(http_resp->body, canonical.private_key.to_vector(),
                                   req->request_aes_key.to_vector(), req->encoded.to_vector(),
                                   ta.ea);
    if (!resp) {
        fprintf(stderr, "[pki-provisioner] FATAL: EC response decode failed: %s\n",
                to_string(resp.error()));
        return std::nullopt;
    }
    if (resp->response_code != EnrolmentResponseCode::Ok || !resp->certificate) {
        fprintf(stderr, "[pki-provisioner] FATAL: EC response rejected (%s)\n",
                to_string(resp->response_code));
        return std::nullopt;
    }

    dump.record("ec_cert", "received", resp->certificate->cert_bytes.to_vector(),
                "issued EC, extracted from ec_response");
    dump.meta("ec_hashed_id_8", hex8(resp->certificate->hashed_id_8));
    dump.meta("curve", to_string(resp->certificate->curve));

    EnrolledEc ec;
    ec.cert = *resp->certificate;
    ec.ec_kp = *ec_kp;

    printf("[pki-provisioner] EC enrolled OK! cert: %zuB  HID8: %s\n", ec.cert.cert_bytes.size(),
           hex8(ec.cert.hashed_id_8).c_str());
    return ec;
}

std::optional<CertInfo> rotate_at(HttpClient& http, const TrustAnchors& ta, const EnrolledEc& ec,
                                  const std::vector<int64_t>& psids, int64_t validity_hours,
                                  StationPrivacy privacy, const std::string& output_dir,
                                  WireDump& dump) {
    auto at_kp = crypto::generate_keypair(ec.cert.curve);
    if (!at_kp) {
        fprintf(stderr, "[pki-provisioner] ERROR: AT keygen failed\n");
        return std::nullopt;
    }

    AtRecord rec;
    rec.at_public_key = at_kp->public_key;
    rec.aa_hashed_id_8 = ta.aa.hashed_id_8;
    rec.ea_hashed_id_8 = ta.ea.hashed_id_8;
    rec.requested_psids.assign(psids.begin(), psids.end());
    rec.validity_period_hours = validity_hours;
    // ecSignature is signed with the EC cert's curve
    rec.curve = ec.cert.curve;
    rec.privacy = privacy;

    std::string err;
    if (!validate_at_record(rec, &err)) {
        fprintf(stderr, "[pki-provisioner] ERROR: AT request rejected locally: %s\n", err.c_str());
        return std::nullopt;
    }

    auto desc = assemble_at_request(rec, std::chrono::system_clock::now());
    auto req = encode_at_request(desc, ta.aa, ta.ea, ec.cert, ec.ec_kp.private_key.to_vector(),
                                 at_kp->private_key.to_vector());
    if (!req) {
        fprintf(stderr, "[pki-provisioner] ERROR: encode_at_request: %s\n", to_string(req.error()));
        return std::nullopt;
    }
    printf("[pki-provisioner] AT request: %zuB\n", req->encoded.size());
    dump.record(
        "at_request", "sent", req->encoded.to_vector(),
        "exact bytes POSTed; carries the PoP and keyTag; requestHash = leftmost 16 of this sha256",
        0, "application/x-its-request");

    auto http_resp = http.post(ta.at_url, req->encoded.to_vector());
    if (!http_resp) {
        fprintf(stderr, "[pki-provisioner] ERROR: POST AT: %s\n", to_string(http_resp.error()));
        return std::nullopt;
    }
    printf("[pki-provisioner] AT HTTP status: %d  body: %zuB\n", http_resp->status_code,
           http_resp->body.size());
    if (http_resp->status_code != 200 || http_resp->body.empty()) {
        fprintf(stderr, "[pki-provisioner] ERROR: AT request failed (HTTP %d)\n",
                http_resp->status_code);
        return std::nullopt;
    }

    dump.record_key("at_request_aes_key", req->request_aes_key.to_vector(),
                    "AES-128 key of the AT request; the response reuses it as PSK");
    dump.record_key("at_private_key", at_kp->private_key.to_vector(),
                    "AT private key (SEC1 scalar)");
    dump.record("at_response", "received", http_resp->body,
                "outer-encrypted; the inner PDU needs the per-request AES key, not dumped",
                http_resp->status_code, header_of(*http_resp, "content-type"));

    auto resp = decode_at_response(http_resp->body, at_kp->private_key.to_vector(),
                                   req->request_aes_key.to_vector(), req->encoded.to_vector(),
                                   ta.aa);
    if (!resp) {
        fprintf(stderr, "[pki-provisioner] ERROR: decode_at_response: %s\n",
                to_string(resp.error()));
        return std::nullopt;
    }
    if (resp->response_code != AuthorizationResponseCode::Ok) {
        fprintf(stderr, "[pki-provisioner] ERROR: AT rejected (%s)\n",
                to_string(resp->response_code));
        return std::nullopt;
    }
    if (!resp->certificate) {
        fprintf(stderr, "[pki-provisioner] ERROR: AT response has no certificate\n");
        return std::nullopt;
    }

    dump.record("at_cert", "received", resp->certificate->cert_bytes.to_vector(),
                "issued AT, extracted from at_response");

    auto hid8 = hid8_of(resp->certificate->cert_bytes.to_vector());
    dump.meta("at_hashed_id_8", hex8(hid8));

    if (!atomic_write(output_dir + "/AT.coer", resp->certificate->cert_bytes.to_vector())) {
        fprintf(stderr, "[pki-provisioner] ERROR: cannot write AT.coer\n");
        return std::nullopt;
    }
    if (!atomic_write_key_pem(output_dir + "/AT.key", at_kp->private_key.to_vector(),
                              ec.cert.curve)) {
        fprintf(stderr, "[pki-provisioner] ERROR: cannot write AT.key\n");
        return std::nullopt;
    }

    printf("[pki-provisioner] AT cert: %zuB  HID8: %s\n", resp->certificate->cert_bytes.size(),
           hex8(hid8).c_str());
    printf("[pki-provisioner] Wrote AT.coer (%zuB) + AT.key (PEM SEC1)\n",
           resp->certificate->cert_bytes.size());
    return resp->certificate;
}

} // namespace provisioning
