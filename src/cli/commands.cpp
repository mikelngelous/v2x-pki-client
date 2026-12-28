// CLI subcommand handlers.

#include "commands.hpp"
#include "io.hpp"
#include "v2xpki/facade.hpp"
#include "v2xpki/version.hpp"
#include "v2xpki/crypto_ec.hpp"
#include "v2xpki/http_client.hpp"
#include "v2xpki/plaintext_file_key_store.hpp"
#include "v2xpki/trust_list.hpp"
#include "v2xpki/sizes.hpp"

#include "internal/cert_parse.hpp"

extern "C" {
#include "Ieee1609Dot2Content.h"
#include "SignedData.h"
#include "asn_application.h"
}

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace std::chrono_literals;

namespace v2xpki::cli {

int cmd_healthz(const Args &a) {
    if (a.pki_url.empty()) {
        std::cerr << "error: --pki-url required\n";
        return 1;
    }
    HttpClient http(HttpClientConfig{"", 15s, true});
    auto resp = http.get(a.pki_url + "/healthz");
    if (!resp) {
        std::cerr << "error: request failed: " << to_string(resp.error()) << "\n";
        return 1;
    }
    if (resp->status_code != 200) {
        std::cerr << "error: HTTP " << resp->status_code << "\n";
        return 1;
    }
    std::cout << body_to_string(resp->body) << '\n';
    return 0;
}

int cmd_version(const Args &a) {
    if (a.pki_url.empty()) {
        std::cerr << "error: --pki-url required\n";
        return 1;
    }
    HttpClient http(HttpClientConfig{"", 15s, true});
    auto resp = http.get(a.pki_url + "/version");
    if (!resp) {
        std::cerr << "error: request failed: " << to_string(resp.error()) << "\n";
        return 1;
    }
    if (resp->status_code != 200) {
        std::cerr << "error: HTTP " << resp->status_code << "\n";
        return 1;
    }
    std::cout << body_to_string(resp->body) << '\n';
    return 0;
}

int cmd_info(const Args &a) {
    if (a.json) {
        std::cout << "{\"name\":\"v2x-pki-client\",\"version\":\"" << v2xpki::kVersion << "\""
                  << ",\"crypto\":\"NIST P-256 / brainpoolP256r1 / brainpoolP384r1\""
                  << ",\"encoding\":\"COER (TS 103 097 v1.3.1)\""
                  << ",\"specs\":\"TS 102 941 v2.2.1 / IEEE 1609.2\""
                  << ",\"keystore\":\"plaintext (DEV)\"}" << '\n';
    } else {
        std::cout << "v2x-pki-client v" << v2xpki::kVersion << "\n"
                  << "  Crypto:    NIST P-256 / brainpoolP256r1 / brainpoolP384r1\n"
                  << "  Encoding:  COER (TS 103 097 v1.3.1)\n"
                  << "  Specs:     TS 102 941 v2.2.1 / IEEE 1609.2\n"
                  << "  KeyStore:  plaintext (DEV ONLY)\n";
    }
    return 0;
}

int cmd_fetch_trust(const Args &a) {
    if (a.pki_url.empty() || a.out_dir.empty()) {
        std::cerr << "error: --pki-url and --out-dir required\n";
        return 1;
    }

    namespace fs = std::filesystem;
    fs::create_directories(a.out_dir);

    HttpClient http(HttpClientConfig{"", 15s, true});
    struct FetchItem {
        const char *endpoint;
        const char *filename;
        const char *label;
    };
    FetchItem items[] = {
        {"/trustanchor", "rca.cert", "RCA"},
        {"/tlm", "tlm.cert", "TLM"},
        {"/ma", "ma.cert", "MA"},
    };

    int errors = 0;
    for (const auto &item : items) {
        auto resp = http.get(a.pki_url + item.endpoint);
        if (!resp) {
            std::cerr << "error: failed to fetch " << item.label << ": " << to_string(resp.error())
                      << "\n";
            ++errors;
            continue;
        }
        if (resp->status_code != 200) {
            std::cerr << "error: failed to fetch " << item.label << " (HTTP " << resp->status_code
                      << ")\n";
            ++errors;
            continue;
        }

        auto path = (fs::path(a.out_dir) / item.filename).string();
        if (!write_file(path, resp->body)) {
            std::cerr << "error: failed to write " << path << "\n";
            ++errors;
            continue;
        }

        auto summary = parse_cert_summary(resp->body);
        if (a.json) {
            std::cout << "{\"cert\":\"" << item.label << "\",\"file\":\"" << path
                      << "\",\"size\":" << resp->body.size() << ",\"hid8\":\""
                      << hid8_hex(summary.hid8) << "\"}" << '\n';
        } else {
            std::cout << item.label << " -> " << path << " (" << resp->body.size() << "B)\n";
            if (summary.valid) print_cert_summary(summary, false);
        }
    }
    return errors > 0 ? 1 : 0;
}

int cmd_lookup_cert(const Args &a) {
    if (a.pki_url.empty() || a.hid8.empty()) {
        std::cerr << "error: --pki-url and --hid8 required\n";
        return 1;
    }

    HttpClient http(HttpClientConfig{"", 15s, true});
    auto resp = http.get(a.pki_url + "/lookup/" + a.hid8);
    if (!resp) {
        std::cerr << "error: lookup failed: " << to_string(resp.error()) << "\n";
        return 1;
    }
    if (resp->status_code != 200) {
        std::cerr << "error: lookup failed (HTTP " << resp->status_code << ")\n";
        return 1;
    }

    auto summary = parse_cert_summary(resp->body);
    if (!summary.valid) {
        std::cerr << "error: failed to parse cert COER\n";
        return 1;
    }

    if (!a.out.empty() && !write_file(a.out, resp->body)) {
        std::cerr << "error: failed to write " << a.out << "\n";
        return 1;
    }

    if (a.json) {
        print_cert_summary(summary, true);
    } else {
        std::cout << "Cert lookup " << a.hid8 << ":\n";
        print_cert_summary(summary, false);
        if (!a.out.empty()) std::cout << "  Saved:          " << a.out << "\n";
    }
    return 0;
}

int cmd_verify_hid8(const Args &a) {
    if (a.cert_path.empty()) {
        std::cerr << "error: --cert-path required\n";
        return 1;
    }

    std::optional<HashedId8> expected;
    if (!a.hid8.empty()) {
        // parse_hid8_hex ignores digits past the sixteenth.
        const bool sixteen_digits = a.hid8.size() == 2 * kHashedId8Len;
        if (sixteen_digits) expected = parse_hid8_hex(a.hid8);
        if (!expected) {
            std::cerr << "error: --hid8 must be 16 hex digits\n";
            return 1;
        }
    }

    auto data = read_file(a.cert_path);
    if (data.empty()) {
        std::cerr << "error: cannot read " << a.cert_path << "\n";
        return 1;
    }

    auto h = compute_hid8(data);
    auto summary = parse_cert_summary(data);
    const bool matches = !expected || *expected == h;

    if (a.json) {
        std::cout << "{\"file\":\"" << a.cert_path << "\",\"size\":" << data.size()
                  << ",\"hid8\":\"" << hid8_hex(h)
                  << "\",\"valid\":" << (summary.valid ? "true" : "false");
        if (expected)
            std::cout << ",\"expected\":\"" << hid8_hex(*expected)
                      << "\",\"match\":" << (matches ? "true" : "false");
        std::cout << "}" << '\n';
    } else {
        std::cout << "File:   " << a.cert_path << " (" << data.size() << "B)\n"
                  << "HID8:   " << hid8_hex(h) << "\n"
                  << "Valid:  " << (summary.valid ? "yes" : "no") << "\n";
        if (expected)
            std::cout << "Expect: " << hid8_hex(*expected) << "\n"
                      << "Match:  " << (matches ? "yes" : "no") << "\n";
        if (summary.valid) print_cert_summary(summary, false);
    }
    if (!summary.valid || !matches) return 1;
    return 0;
}

static const std::string &cpoc_url(const Args &a) {
    return a.cpoc_url.empty() ? a.pki_url : a.cpoc_url;
}

int cmd_fetch_ectl(const Args &a) {
    const auto &base = cpoc_url(a);
    if (base.empty()) {
        std::cerr << "error: --cpoc-url or --pki-url required\n";
        return 1;
    }

    std::string ectl_url = a.tlm_hid8.empty() ? (base + "/getectl")
                                              : (base + "/getectl/" + a.tlm_hid8);

    HttpClient http(HttpClientConfig{"", 15s, true});
    auto resp = http.get(ectl_url);
    if (!resp) {
        std::cerr << "error: failed to fetch ECTL: " << to_string(resp.error()) << "\n";
        return 1;
    }
    if (resp->status_code != 200) {
        std::cerr << "error: failed to fetch ECTL (HTTP " << resp->status_code << ")\n";
        return 1;
    }

    std::optional<CertInfo> tlm;
    if (!a.tlm_cert.empty()) {
        auto tlm_bytes = read_file(a.tlm_cert);
        if (tlm_bytes.empty()) {
            std::cerr << "error: cannot read TLM cert from " << a.tlm_cert << "\n";
            return 1;
        }
        tlm = cert::from_coer(tlm_bytes);
        if (tlm->cert_bytes.empty()) {
            std::cerr << "error: TLM cert at " << a.tlm_cert << " does not decode\n";
            return 1;
        }
    }

    auto topo = tlm ? decode_ectl(resp->body, tlm->public_key.to_vector(),
                                  tlm->cert_bytes.to_vector())
                    : decode_ectl(resp->body);
    if (!topo) {
        std::cerr << "error: failed to decode ECTL: " << to_string(topo.error()) << "\n";
        return 1;
    }
    // No default here: without --tlm-cert nothing verified, and that must never read as success.
    bool verified = tlm.has_value() && topo->ectl_signature_verified;
    if (tlm && !verified) {
        std::cerr << "error: ECTL signature verification failed against " << a.tlm_cert << "\n";
        return 1;
    }

    if (!a.out.empty() && !write_file(a.out, resp->body)) {
        std::cerr << "error: failed to write " << a.out << "\n";
        return 1;
    }

    if (a.json) {
        std::cout << "{\"size\":" << resp->body.size()
                  << ",\"verified\":" << (verified ? "true" : "false")
                  << ",\"rcas\":" << topo->rcas.size() << ",\"eas\":" << topo->eas.size()
                  << ",\"aas\":" << topo->aas.size() << ",\"dcs\":" << topo->dcs.size()
                  << ",\"next_update\":" << topo->ectl_next_update
                  << ",\"expired\":" << (topo->ectl_expired ? "true" : "false") << "}\n";
    } else {
        std::cout << "ECTL (" << resp->body.size() << "B)\n"
                  << "  Verified:  " << (verified ? "yes" : "no (no --tlm-cert given)") << "\n"
                  << "  RCAs:      " << topo->rcas.size() << "\n"
                  << "  EAs:       " << topo->eas.size() << "\n"
                  << "  AAs:       " << topo->aas.size() << "\n"
                  << "  DCs:       " << topo->dcs.size() << "\n"
                  << "  Expired:   " << (topo->ectl_expired ? "yes" : "no") << "\n";
        if (!a.out.empty()) std::cout << "  Saved:     " << a.out << "\n";
    }

    return 0;
}

static void log_to_stderr(void *, std::string_view m) { std::cerr << m; }

int cmd_discover(const Args &a) {
    if (cpoc_url(a).empty()) {
        std::cerr << "error: --cpoc-url or --pki-url required\n";
        return 1;
    }

    namespace fs = std::filesystem;
    std::string ks_dir = a.keystore_dir.empty() ? "/tmp/pki-discover" : a.keystore_dir;
    fs::create_directories(ks_dir);

    PkiClientConfig cfg;
    cfg.tlm_url = cpoc_url(a);
    cfg.tlm_hid8 = a.tlm_hid8;
    cfg.rca_hid8 = a.rca_hid8;
    cfg.keystore_dir = ks_dir;
    cfg.timeout = 15s;
    cfg.verify_tls = true;
    cfg.log = log_to_stderr;

    PkiClient client(cfg);
    auto topo = client.discover_trust();
    if (!topo) {
        std::cerr << "error: trust discovery failed: " << to_string(topo.error()) << "\n";
        return 1;
    }

    if (a.json) {
        std::cout << "{\"status\":\"ok\"";
        if (topo->tlm)
            std::cout << ",\"tlm_hid8\":\"" << hid8_hex_upper(topo->tlm->hashed_id_8) << "\"";
        std::cout << ",\"rcas\":[";
        for (size_t i = 0; i < topo->rcas.size(); ++i) {
            if (i > 0) std::cout << ",";
            std::cout << "\"" << hid8_hex_upper(topo->rcas[i].hashed_id_8) << "\"";
        }
        std::cout << "],\"eas\":[";
        for (size_t i = 0; i < topo->eas.size(); ++i) {
            if (i > 0) std::cout << ",";
            std::cout << "{\"hid8\":\"" << hid8_hex_upper(topo->eas[i].cert.hashed_id_8)
                      << "\",\"its_access_point\":\"" << topo->eas[i].its_access_point
                      << "\",\"aa_access_point\":\"" << topo->eas[i].aa_access_point << "\"}";
        }
        std::cout << "],\"aas\":[";
        for (size_t i = 0; i < topo->aas.size(); ++i) {
            if (i > 0) std::cout << ",";
            std::cout << "{\"hid8\":\"" << hid8_hex_upper(topo->aas[i].cert.hashed_id_8)
                      << "\",\"access_point\":\"" << topo->aas[i].access_point << "\"}";
        }
        std::cout << "],\"dcs\":[";
        for (size_t i = 0; i < topo->dcs.size(); ++i) {
            if (i > 0) std::cout << ",";
            std::cout << "{\"url\":\"" << topo->dcs[i].url << "\"}";
        }
        std::cout << "]"
                  << ",\"ectl_sig_verified\":" << (topo->ectl_signature_verified ? "true" : "false")
                  << ",\"ctl_sig_verified\":" << (topo->ctl_signature_verified ? "true" : "false")
                  << "}" << '\n';
    } else {
        std::cout << "=== CCMS Trust Topology ===\n\n";

        if (topo->tlm) {
            std::cout << "TLM:\n"
                      << "  HID8:    " << hid8_hex_upper(topo->tlm->hashed_id_8) << "\n"
                      << "  Self:    " << (topo->tlm->is_self_signed ? "yes" : "no") << "\n"
                      << "  Curve:   " << to_string(topo->tlm->curve) << "\n"
                      << "  PubKey:  "
                      << (topo->tlm->public_key.empty()
                              ? "missing"
                              : std::to_string(topo->tlm->public_key.size()) + "B")
                      << "\n\n";
        }

        std::cout << "RCA(s): " << topo->rcas.size() << "\n";
        for (const auto &rca : topo->rcas) {
            std::cout << "  HID8:    " << hid8_hex_upper(rca.hashed_id_8) << "\n"
                      << "  Self:    " << (rca.is_self_signed ? "yes" : "no") << "\n";
        }
        std::cout << "\n";

        std::cout << "EA(s): " << topo->eas.size() << "\n";
        for (const auto &ea : topo->eas) {
            std::cout << "  HID8:             " << hid8_hex_upper(ea.cert.hashed_id_8) << "\n"
                      << "  its_access_point: " << ea.its_access_point << "\n"
                      << "  aa_access_point:  " << ea.aa_access_point << "\n";
        }
        std::cout << "\n";

        std::cout << "AA(s): " << topo->aas.size() << "\n";
        for (const auto &aa : topo->aas) {
            std::cout << "  HID8:         " << hid8_hex_upper(aa.cert.hashed_id_8) << "\n"
                      << "  access_point: " << aa.access_point << "\n";
        }
        std::cout << "\n";

        std::cout << "DC(s): " << topo->dcs.size() << "\n";
        for (const auto &dc : topo->dcs) {
            std::cout << "  url:    " << dc.url << "\n"
                      << "  serves: ";
            for (size_t j = 0; j < dc.serves.size(); ++j) {
                if (j > 0) std::cout << ", ";
                std::cout << hid8_hex_upper(dc.serves[j]);
            }
            std::cout << "\n";
        }
        std::cout << "\n";

        std::cout << "Signature verification:\n"
                  << "  ECTL (TLM): "
                  << (topo->ectl_signature_verified ? "VERIFIED" : "not verified") << "\n"
                  << "  CTL  (RCA): "
                  << (topo->ctl_signature_verified ? "VERIFIED" : "not verified") << "\n";
    }

    return 0;
}

int cmd_fetch_crl(const Args &a) {
    if (cpoc_url(a).empty() || a.rca_hid8.empty()) {
        std::cerr << "error: --cpoc-url (or --pki-url) and --rca-hid8 required\n";
        return 1;
    }
    auto rca = parse_hid8_hex(a.rca_hid8);
    if (!rca) {
        std::cerr << "error: --rca-hid8 must be 16 hex digits\n";
        return 1;
    }

    namespace fs = std::filesystem;
    std::string ks_dir = a.keystore_dir.empty() ? "/tmp/pki-discover" : a.keystore_dir;
    fs::create_directories(ks_dir);

    PkiClientConfig cfg;
    cfg.tlm_url = cpoc_url(a);
    cfg.tlm_hid8 = a.tlm_hid8;
    cfg.rca_hid8 = a.rca_hid8;
    cfg.keystore_dir = ks_dir;
    cfg.timeout = 15s;
    cfg.verify_tls = true;
    cfg.log = log_to_stderr;

    PkiClient client(cfg);
    auto topo = client.discover_trust();
    if (!topo) {
        std::cerr << "error: trust discovery failed: " << to_string(topo.error()) << "\n";
        return 1;
    }
    auto crl = client.fetch_crl(*rca);
    if (!crl) {
        std::cerr << "error: CRL failed: " << to_string(crl.error()) << "\n";
        return 1;
    }

    if (a.json) {
        std::cout << "{\"status\":\"ok\",\"issuer\":\"" << hid8_hex_upper(crl->issuer_hid8)
                  << "\",\"this_update\":" << crl->this_update
                  << ",\"next_update\":" << crl->next_update << ",\"revoked\":[";
        for (size_t i = 0; i < crl->revoked.size(); ++i) {
            if (i > 0) std::cout << ",";
            std::cout << "\"" << hid8_hex_upper(crl->revoked[i]) << "\"";
        }
        std::cout << "]}\n";
    } else {
        std::cout << "CRL of " << hid8_hex_upper(crl->issuer_hid8) << " (signature verified)\n"
                  << "  thisUpdate: " << crl->this_update << " (Time32)\n"
                  << "  nextUpdate: " << crl->next_update << " (Time32)\n"
                  << "  Revoked:    " << crl->revoked.size() << "\n";
        for (const auto &h : crl->revoked)
            std::cout << "    " << hid8_hex_upper(h) << "\n";
    }
    return 0;
}

int cmd_enrol(const Args &a) {
    if (a.pki_url.empty() || a.keystore_dir.empty()) {
        std::cerr << "error: --pki-url and --keystore-dir required\n";
        return 1;
    }

    namespace fs = std::filesystem;
    fs::create_directories(a.keystore_dir);
    auto trust_dir = (fs::path(a.keystore_dir) / "trust").string();
    fs::create_directories(trust_dir);

    std::string ea_url = a.ea_url.empty() ? (a.pki_url + "/ec-request") : a.ea_url;

    HttpClient http(HttpClientConfig{"", 15s, true});
    auto ea_resp = http.get(a.pki_url + "/cert/ea");
    if (!ea_resp) {
        std::cerr << "error: failed to fetch EA cert: " << to_string(ea_resp.error()) << "\n";
        return 1;
    }
    if (ea_resp->status_code != 200) {
        std::cerr << "error: failed to fetch EA cert (HTTP " << ea_resp->status_code << ")\n";
        return 1;
    }
    const auto ea_path = trust_dir + "/ea.cert";
    if (!write_file(ea_path, ea_resp->body)) {
        std::cerr << "error: failed to write " << ea_path << "\n";
        return 1;
    }

    if (!a.json) std::cout << "EA cert fetched (" << ea_resp->body.size() << "B)\n";

    // validate_chain walks up to the RCA, so it must be local.
    auto rca_resp = http.get(a.pki_url + "/trustanchor");
    if (!rca_resp || rca_resp->status_code != 200) {
        std::cerr << "error: failed to fetch trust anchor (HTTP "
                  << (rca_resp ? rca_resp->status_code : 0) << ")\n";
        return 1;
    }
    const auto rca_path = trust_dir + "/rca.cert";
    if (!write_file(rca_path, rca_resp->body)) {
        std::cerr << "error: failed to write " << rca_path << "\n";
        return 1;
    }
    if (!a.json) std::cout << "RCA cert fetched (" << rca_resp->body.size() << "B)\n";

    PkiClientConfig cfg;
    cfg.ea_url = ea_url;
    cfg.tlm_url = a.pki_url;
    cfg.trust_dir = trust_dir;
    cfg.keystore_dir = a.keystore_dir;
    cfg.timeout = 15s;
    cfg.verify_tls = true;

    PkiClient client(cfg);

    Curve curve = parse_curve(a.curve_str);
    std::string key_id = a.canonical_key.empty() ? "canonical" : a.canonical_key;
    auto handle_opt = KeyHandle::from(key_id);
    if (!handle_opt) {
        std::cerr << "error: --canonical-key must be 1-64 chars of [A-Za-z0-9_-]\n";
        return 1;
    }
    auto &handle = *handle_opt;
    auto existing = client.key_store().load_keypair(handle);
    KeyPair kp;
    if (existing) {
        kp = *existing;
        if (!a.json) std::cout << "Canonical key loaded: " << key_id << "\n";
    } else {
        auto gen = crypto::generate_keypair(curve);
        if (!gen) {
            std::cerr << "error: keygen failed\n";
            return 1;
        }
        kp = *gen;
        client.key_store().store_keypair(handle, kp);
        if (!a.json)
            std::cout << "Canonical key generated: " << key_id << " (" << to_string(curve) << ")\n";
    }

    auto ec_handle_opt = KeyHandle::from(key_id + "-ec");
    if (!ec_handle_opt) {
        std::cerr << "error: --canonical-key too long to derive an EC key handle\n";
        return 1;
    }
    auto ec_kp = crypto::generate_keypair(curve);
    if (!ec_kp || !client.key_store().store_keypair(*ec_handle_opt, *ec_kp)) {
        std::cerr << "error: EC keygen failed\n";
        return 1;
    }
    if (!a.json) std::cout << "EC verification key generated: " << key_id << "-ec\n";

    auto ea_hid8 = compute_hid8(ea_resp->body);
    if (!a.json) std::cout << "EA HID8: " << hid8_hex(ea_hid8) << "\n";

    std::string canonical_id = a.canonical_id_set ? a.canonical_id : "v2xpki-its-s";
    if (canonical_id.empty() || canonical_id.size() > 64) {
        std::cerr << "error: canonical-id must be 1-64 bytes\n";
        return 1;
    }

    const auto cid_path = (fs::path(a.keystore_dir) / "canonical.id").string();
    if (!write_file(cid_path, std::vector<uint8_t>(canonical_id.begin(), canonical_id.end()))) {
        std::cerr << "error: failed to write " << cid_path << "\n";
        return 1;
    }

    EcRecord rec;
    rec.canonical_public_key = kp.public_key;
    rec.verification_public_key = ec_kp->public_key;
    rec.ea_hashed_id_8 = ea_hid8;
    rec.requested_psids = {ec_request_permission()};
    rec.validity_period_days = 30;
    rec.curve = curve;
    rec.its_id = canonical_id;

    if (!a.json)
        std::cout << "Sending EC request to " << ea_url << " (canonical-id: " << canonical_id
                  << ")...\n";
    auto result = client.request_enrolment_credential(handle, *ec_handle_opt, rec);
    if (!result) {
        std::cerr << "error: enrolment request failed: " << to_string(result.error()) << "\n";
        return 1;
    }

    std::string ec_path = a.out.empty() ? (a.keystore_dir + "/ec.cert") : a.out;
    if (!write_file(ec_path, result->cert_bytes.to_vector())) {
        std::cerr << "error: failed to write " << ec_path << "\n";
        return 1;
    }

    auto ec_hid8 = compute_hid8(result->cert_bytes.to_vector());
    if (a.json) {
        std::cout << "{\"status\":\"ok\",\"ec_cert\":\"" << ec_path << "\",\"hid8\":\""
                  << hid8_hex(ec_hid8) << "\"}" << '\n';
    } else {
        std::cout << "EC cert received -> " << ec_path << "\n";
        std::cout << "  HID8: " << hid8_hex(ec_hid8) << "\n";
    }
    return 0;
}

int cmd_request_at(const Args &a) {
    const auto privacy = parse_station_privacy(a.privacy_str);
    if (privacy == StationPrivacy::Unset) {
        std::cerr << "error: --privacy with-privacy|no-privacy is required\n";
        return 1;
    }
    if (a.pki_url.empty() || a.keystore_dir.empty()) {
        std::cerr << "error: --pki-url and --keystore-dir required\n";
        return 1;
    }

    namespace fs = std::filesystem;
    auto trust_dir = (fs::path(a.keystore_dir) / "trust").string();
    std::string out_dir = a.out_dir.empty() ? a.keystore_dir : a.out_dir;
    std::string aa_url = a.aa_url.empty() ? (a.pki_url + "/at-request") : a.aa_url;

    HttpClient http(HttpClientConfig{"", 15s, true});
    auto aa_resp = http.get(a.pki_url + "/cert/aa");
    auto ea_resp = http.get(a.pki_url + "/cert/ea");
    if (!aa_resp) {
        std::cerr << "error: failed to fetch AA cert: " << to_string(aa_resp.error()) << "\n";
        return 1;
    }
    if (aa_resp->status_code != 200) {
        std::cerr << "error: failed to fetch AA cert (HTTP " << aa_resp->status_code << ")\n";
        return 1;
    }
    fs::create_directories(trust_dir);
    const auto aa_path = trust_dir + "/aa.cert";
    if (!write_file(aa_path, aa_resp->body)) {
        std::cerr << "error: failed to write " << aa_path << "\n";
        return 1;
    }

    // validate_chain walks up to the RCA, so it must be local.
    auto rca_resp = http.get(a.pki_url + "/trustanchor");
    if (!rca_resp || rca_resp->status_code != 200) {
        std::cerr << "error: failed to fetch trust anchor (HTTP "
                  << (rca_resp ? rca_resp->status_code : 0) << ")\n";
        return 1;
    }
    const auto rca_path = trust_dir + "/rca.cert";
    if (!write_file(rca_path, rca_resp->body)) {
        std::cerr << "error: failed to write " << rca_path << "\n";
        return 1;
    }
    const auto ea_path = trust_dir + "/ea.cert";
    if (ea_resp && ea_resp->status_code == 200 && !write_file(ea_path, ea_resp->body)) {
        std::cerr << "error: failed to write " << ea_path << "\n";
        return 1;
    }

    std::string canonical_id;
    if (a.canonical_id_set) {
        canonical_id = a.canonical_id;
    } else {
        auto cid_path = (fs::path(a.keystore_dir) / "canonical.id").string();
        std::ifstream ifs(cid_path, std::ios::binary);
        if (ifs)
            canonical_id.assign(std::istreambuf_iterator<char>(ifs),
                                std::istreambuf_iterator<char>());
    }
    if (canonical_id.empty()) canonical_id = "v2xpki-its-s";
    if (canonical_id.size() > 64) {
        std::cerr << "error: canonical-id must be 1-64 bytes\n";
        return 1;
    }
    if (!a.json) std::cout << "Canonical ID: " << canonical_id << "\n";

    std::string key_id = a.canonical_key.empty() ? "canonical" : a.canonical_key;
    std::string ec_key_id = key_id + "-ec";

    std::string ec_cert_path = a.ec_cert.empty() ? (a.keystore_dir + "/ec.cert") : a.ec_cert;
    auto ec_cert_bytes = read_file(ec_cert_path);
    if (ec_cert_bytes.empty()) {
        std::cerr << "error: cannot read EC cert from " << ec_cert_path << "\n";
        return 1;
    }

    PkiClientConfig cfg;
    cfg.aa_url = aa_url;
    cfg.tlm_url = a.pki_url;
    cfg.trust_dir = trust_dir;
    cfg.keystore_dir = a.keystore_dir;
    cfg.timeout = 15s;
    cfg.verify_tls = true;

    PkiClient client(cfg);

    auto handle_opt = KeyHandle::from(ec_key_id);
    if (!handle_opt) {
        std::cerr << "error: --canonical-key too long to derive an EC key handle\n";
        return 1;
    }
    auto &handle = *handle_opt;
    auto kp = client.key_store().load_keypair(handle);
    if (!kp) {
        std::cerr << "error: cannot load EC key '" << ec_key_id << "' (run enrol first)\n";
        return 1;
    }

    auto ec_cert_sb = StaticBytes<kMaxCoerMessageLen>::from(ec_cert_bytes);
    if (!ec_cert_sb) {
        std::cerr << "error: EC cert too large (" << ec_cert_bytes.size() << "B)\n";
        return 1;
    }

    CertInfo ec_ci;
    ec_ci.cert_bytes = *ec_cert_sb;
    // ecSignature is signed with the EC cert's curve
    ec_ci.curve = cert::from_coer(ec_cert_bytes).curve;
    auto ec_h = compute_hid8(ec_cert_bytes);
    ec_ci.hashed_id_8 = ec_h;
    ec_ci.public_key = kp->public_key;

    if (!a.json)
        std::cout << "EC cert loaded: " << ec_cert_path << " (" << ec_cert_bytes.size() << "B"
                  << ", HID8 " << hid8_hex(ec_h) << ")\n";

    auto aa_hid8 = compute_hid8(aa_resp->body);
    if (!ea_resp || ea_resp->status_code != 200) {
        std::cerr << "error: failed to fetch EA cert (HTTP " << (ea_resp ? ea_resp->status_code : 0)
                  << ")\n";
        return 1;
    }
    auto ea_hid8_val = compute_hid8(ea_resp->body);

    Curve curve = ec_ci.curve;
    if (!a.curve_str.empty() && parse_curve(a.curve_str) != curve)
        std::cerr << "warning: --curve overridden by EC cert curve (" << to_string(curve) << ")\n";

    auto at_kp = crypto::generate_keypair(curve);
    if (!at_kp) {
        std::cerr << "error: AT keygen failed\n";
        return 1;
    }
    auto at_handle_opt = KeyHandle::from(key_id + "-at");
    if (!at_handle_opt) {
        std::cerr << "error: --canonical-key too long to derive an AT key handle\n";
        return 1;
    }
    auto &at_handle = *at_handle_opt;
    client.key_store().store_keypair(at_handle, *at_kp);

    AtRecord rec;
    rec.at_public_key = at_kp->public_key;
    rec.aa_hashed_id_8 = aa_hid8;
    rec.ea_hashed_id_8 = ea_hid8_val;
    rec.requested_psids = {36};
    rec.validity_period_hours = 24;
    rec.curve = curve;
    rec.privacy = privacy;

    if (!a.json) std::cout << "Sending AT request to " << aa_url << "...\n";
    auto result = client.request_authorization_ticket(handle, ec_ci, at_handle, rec);
    if (!result) {
        std::cerr << "error: AT request failed: " << to_string(result.error()) << "\n";
        return 1;
    }

    std::string at_path = a.out.empty() ? (out_dir + "/at.cert") : a.out;
    if (!write_file(at_path, result->cert_bytes.to_vector())) {
        std::cerr << "error: failed to write " << at_path << "\n";
        return 1;
    }

    auto at_hid8 = compute_hid8(result->cert_bytes.to_vector());
    if (a.json) {
        std::cout << "{\"status\":\"ok\",\"at_cert\":\"" << at_path << "\",\"hid8\":\""
                  << hid8_hex(at_hid8) << "\"}" << '\n';
    } else {
        std::cout << "AT cert received -> " << at_path << "\n";
        std::cout << "  HID8: " << hid8_hex(at_hid8) << "\n";
    }
    return 0;
}

} // namespace v2xpki::cli
