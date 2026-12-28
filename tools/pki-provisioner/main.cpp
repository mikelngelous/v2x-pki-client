// V2X credential provisioner. Produces AT.coer + AT.key + AA.coer + RCA.coer for V2X stacks
// consuming per-station credentials.

#include "pki-provisioner/flow.hpp"
#include "pki-provisioner/psids.hpp"
#include "pki-provisioner/schedule.hpp"

#include "v2xpki/crypto_ec.hpp"
#include "v2xpki/http_client.hpp"
#include "v2xpki/plaintext_file_key_store.hpp"
#include "v2xpki/sizes.hpp"
#include "v2xpki/version.hpp"

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <optional>
#include <random>
#include <string>
#include <sys/stat.h>
#include <thread>
#include <vector>

using namespace v2xpki;

static volatile sig_atomic_t g_running = 1;

static void signal_handler(int) { g_running = 0; }

struct Config {
    std::string pki_base_url = "https://pki.skyv2x.com";
    std::string tlm_hid8; // empty -> bootstrap TLM via /tlm shortcut
    std::string rca_hid8;
    std::string its_id;
    bool show_canonical_key = false;
    std::string output_dir = "./v3-certs";
    int64_t validity_period_hours = 168;
    double rotation_ratio = 0.8;
    std::vector<int64_t> psids = {36, 37, 141};
    int64_t ec_validity_days = 30;
    bool oneshot = false;
    std::string dump_dir; // empty -> no wire dump
    Curve curve = Curve::NistP256;
    StationPrivacy privacy = StationPrivacy::Unset;
    bool dump_keys = false; // CLI flag only: an env var must not be able to turn this on
};

static std::string env_or(const char *name, const std::string &def) {
    const char *v = getenv(name);
    return v ? v : def;
}

static std::vector<int64_t> psids_or_exit(const char *list) {
    auto psids = provisioning::parse_psids(list);
    if (!psids) {
        fprintf(stderr, "[pki-provisioner] FATAL: invalid PSID list '%s'\n", list);
        exit(2);
    }
    return *psids;
}

static Config parse_config(int argc, char *argv[]) {
    Config cfg;
    cfg.pki_base_url = env_or("PKI_BASE_URL", cfg.pki_base_url);
    cfg.tlm_hid8 = env_or("TLM_HID8", cfg.tlm_hid8);
    cfg.rca_hid8 = env_or("RCA_HID8", cfg.rca_hid8);
    cfg.its_id = env_or("ITS_ID", cfg.its_id);
    cfg.output_dir = env_or("AT_OUTPUT_DIR", cfg.output_dir);
    cfg.dump_dir = env_or("WIRE_DUMP_DIR", cfg.dump_dir);

    cfg.privacy = parse_station_privacy(env_or("STATION_PRIVACY", ""));

    const char *vh = getenv("AT_VALIDITY_HOURS");
    if (vh) cfg.validity_period_hours = std::atol(vh);

    const char *rr = getenv("AT_ROTATION_RATIO");
    if (rr) cfg.rotation_ratio = std::atof(rr);

    const char *ed = getenv("EC_VALIDITY_DAYS");
    if (ed) cfg.ec_validity_days = std::atol(ed);

    const char *ps = getenv("AT_PSIDS");
    if (ps) cfg.psids = psids_or_exit(ps);

    for (int i = 1; i < argc; i++) {
        std::string arg = argv[i];
        if ((arg == "--url" || arg == "-u") && i + 1 < argc)
            cfg.pki_base_url = argv[++i];
        else if (arg == "--tlm-hid8" && i + 1 < argc)
            cfg.tlm_hid8 = argv[++i];
        else if (arg == "--rca-hid8" && i + 1 < argc)
            cfg.rca_hid8 = argv[++i];
        else if (arg == "--its-id" && i + 1 < argc)
            cfg.its_id = argv[++i];
        else if (arg == "--show-canonical-key")
            cfg.show_canonical_key = true;
        else if (arg == "--dump-dir" && i + 1 < argc)
            cfg.dump_dir = argv[++i];
        else if (arg == "--dump-private-keys-insecure")
            cfg.dump_keys = true;
        else if (arg == "--curve" && i + 1 < argc) {
            std::string c = argv[++i];
            if (c == "brainpool-p256r1")
                cfg.curve = Curve::BrainpoolP256r1;
            else if (c != "nist-p256") {
                fprintf(stderr, "[pki-provisioner] FATAL: unsupported curve '%s'\n", c.c_str());
                exit(2);
            }
        } else if ((arg == "--output" || arg == "-o") && i + 1 < argc)
            cfg.output_dir = argv[++i];
        else if (arg == "--privacy" && i + 1 < argc)
            cfg.privacy = parse_station_privacy(argv[++i]);
        else if (arg == "--psids" && i + 1 < argc)
            cfg.psids = psids_or_exit(argv[++i]);
        else if (arg == "--validity-hours" && i + 1 < argc)
            cfg.validity_period_hours = std::atol(argv[++i]);
        else if (arg == "--rotation-ratio" && i + 1 < argc)
            cfg.rotation_ratio = std::atof(argv[++i]);
        else if (arg == "--oneshot")
            cfg.oneshot = true;
        else if (arg == "--help" || arg == "-h") {
            printf("Usage: pki-provisioner [OPTIONS]\n\n"
                   "Options:\n"
                   "  -u, --url URL           CPOC URL (default: https://pki.skyv2x.com)\n"
                   "  --tlm-hid8 HEX          Pinned TLM (default: /tlm shortcut)\n"
                   "  --rca-hid8 HEX          Root CA (default: first with an EA/AA)\n"
                   "  --its-id ID             Canonical id registered with the EA\n"
                   "  --show-canonical-key    Print the canonical public key (hex) and exit\n"
                   "  -o, --output DIR        Output directory (default: ./v3-certs)\n"
                   "  --privacy CLASS         Required: with-privacy, no-privacy\n"
                   "  --psids LIST            AT PSIDs, comma-separated (default: 36,37,141)\n"
                   "  --validity-hours N      AT validity in hours (default: 168)\n"
                   "  --rotation-ratio R      Rotate at R*validity (default: 0.8)\n"
                   "  --oneshot               One rotation, then exit\n"
                   "  -h, --help              Show this help\n\n"
                   "Environment variables:\n"
                   "  PKI_BASE_URL, TLM_HID8, RCA_HID8, ITS_ID, STATION_PRIVACY,\n"
                   "  AT_OUTPUT_DIR, AT_PSIDS, AT_VALIDITY_HOURS, AT_ROTATION_RATIO,\n"
                   "  EC_VALIDITY_DAYS\n");
            exit(0);
        }
    }

    if (cfg.privacy == StationPrivacy::Unset && !cfg.show_canonical_key) {
        fprintf(stderr, "[pki-provisioner] FATAL: --privacy with-privacy|no-privacy is required\n");
        exit(2);
    }

    if (cfg.dump_keys) {
        if (cfg.dump_dir.empty()) {
            fprintf(stderr,
                    "[pki-provisioner] FATAL: --dump-private-keys-insecure needs --dump-dir\n");
            exit(2);
        }
        fprintf(stderr,
                "[pki-provisioner] WARNING: writing PRIVATE KEY material to %s — this station is "
                "disposable, never reuse it and never publish that directory.\n",
                cfg.dump_dir.c_str());
    }

    return cfg;
}

// TS 102 941 §6.1.2
static std::optional<KeyPair> canonical_key(const std::string &output_dir, Curve curve) {
    PlaintextFileKeyStore store(std::filesystem::path(output_dir) / "keys");
    const auto handle = *KeyHandle::from("canonical");
    if (auto kp = store.load_keypair(handle)) return kp;
    auto kp = crypto::generate_keypair(curve);
    if (!kp || !store.store_keypair(handle, *kp)) return std::nullopt;
    return kp;
}

static std::string to_hex(const uint8_t *data, size_t len) {
    static const char kDigits[] = "0123456789ABCDEF";
    std::string out;
    for (size_t i = 0; i < len; ++i) {
        out += kDigits[data[i] >> 4];
        out += kDigits[data[i] & 0x0F];
    }
    return out;
}

static int64_t tai_now() { return unix_to_tai_seconds(static_cast<int64_t>(time(nullptr))); }

static void sleep_interruptible(long seconds) {
    for (long i = 0; i < seconds && g_running; i++)
        std::this_thread::sleep_for(std::chrono::seconds(1));
}

int main(int argc, char *argv[]) {
    Config cfg = parse_config(argc, argv);

    mkdir(cfg.output_dir.c_str(), 0755);
    auto canonical = canonical_key(cfg.output_dir, cfg.curve);
    if (!canonical) {
        fprintf(stderr, "[pki-provisioner] FATAL: cannot load or create the canonical key\n");
        return 1;
    }
    if (cfg.show_canonical_key) {
        printf("%s\n", to_hex(canonical->public_key.data(), canonical->public_key.size()).c_str());
        return 0;
    }

    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    printf("[pki-provisioner] pki-provisioner starting\n");
    printf("[pki-provisioner] CPOC URL:         %s\n", cfg.pki_base_url.c_str());
    printf("[pki-provisioner] TLM HID8:         %s\n",
           cfg.tlm_hid8.empty() ? "(bootstrap via /tlm)" : cfg.tlm_hid8.c_str());
    printf("[pki-provisioner] RCA HID8:         %s\n",
           cfg.rca_hid8.empty() ? "(first with an EA/AA pair)" : cfg.rca_hid8.c_str());
    printf("[pki-provisioner] Output dir:       %s\n", cfg.output_dir.c_str());
    printf("[pki-provisioner] Validity:         %ldh\n", (long)cfg.validity_period_hours);
    printf("[pki-provisioner] Rotation ratio:   %.2f\n", cfg.rotation_ratio);
    printf("[pki-provisioner] Mode:             %s\n", cfg.oneshot ? "oneshot" : "continuous");

    printf("\n[pki-provisioner] === Trust discovery ===\n");
    provisioning::WireDump dump(cfg.dump_dir, cfg.dump_keys);
    dump.meta("pki_base_url", cfg.pki_base_url);
    dump.meta("client_version", v2xpki::kVersion);

    auto anchors = provisioning::discover(cfg.pki_base_url, cfg.tlm_hid8, cfg.rca_hid8,
                                          cfg.output_dir);
    if (!anchors) return 1;
    if (!provisioning::write_anchors(*anchors, cfg.output_dir, dump)) return 1;

    HttpClient http(HttpClientConfig{"", std::chrono::seconds{30}, true});

    printf("\n[pki-provisioner] === EC Enrollment ===\n");
    auto ec = provisioning::enrol_ec(http, *anchors, *canonical, cfg.its_id, cfg.ec_validity_days,
                                     dump, cfg.curve);
    if (!ec) return 1;

    std::random_device seed;
    std::mt19937 rng(seed());
    std::uniform_real_distribution<double> draw(0.0, 1.0);
    unsigned failures = 0;
    int rotation_count = 0;
    while (g_running) {
        rotation_count++;
        printf("\n[pki-provisioner] === AT Rotation #%d ===\n", rotation_count);

        if (provisioning::ec_expired(ec->cert.validity_start, ec->cert.validity_duration_seconds,
                                     tai_now())) {
            printf("[pki-provisioner] EC expired, enrolling again\n");
            auto renewed = provisioning::enrol_ec(http, *anchors, *canonical, cfg.its_id,
                                                  cfg.ec_validity_days, dump, cfg.curve);
            if (!renewed) {
                const auto retry = provisioning::retry_wait(++failures, draw(rng));
                fprintf(stderr, "[pki-provisioner] enrolment failed, retrying in %llds\n",
                        static_cast<long long>(retry.count()));
                sleep_interruptible(static_cast<long>(retry.count()));
                continue;
            }
            ec = std::move(renewed);
        }

        auto at = provisioning::rotate_at(http, *anchors, *ec, cfg.psids, cfg.validity_period_hours,
                                          cfg.privacy, cfg.output_dir, dump);
        if (at) dump.flush();
        if (!at) {
            if (cfg.oneshot) return 1;
            const auto wait = provisioning::retry_wait(++failures, draw(rng));
            fprintf(stderr, "[pki-provisioner] rotation failed, retrying in %llds\n",
                    static_cast<long long>(wait.count()));
            sleep_interruptible(static_cast<long>(wait.count()));
            continue;
        }

        if (cfg.oneshot) {
            printf("\n[pki-provisioner] Oneshot mode — exiting.\n");
            break;
        }

        const std::chrono::seconds issued{static_cast<long long>(at->validity_duration_seconds)};
        if (issued < std::chrono::hours{cfg.validity_period_hours})
            fprintf(stderr, "[pki-provisioner] WARNING: AT issued for %.1fh, %ldh requested\n",
                    static_cast<double>(issued.count()) / 3600.0, (long)cfg.validity_period_hours);
        const auto wait = provisioning::until_rotation(at->validity_start, issued,
                                                       cfg.rotation_ratio, draw(rng), tai_now());
        if (!wait) {
            const auto retry = provisioning::retry_wait(++failures, draw(rng));
            fprintf(stderr,
                    "[pki-provisioner] AT already past its rotation point, next request in %llds\n",
                    static_cast<long long>(retry.count()));
            sleep_interruptible(static_cast<long>(retry.count()));
            continue;
        }
        failures = 0;
        printf("[pki-provisioner] Next rotation in %.1fh [at most %.0f%% of the issued %.1fh]\n",
               static_cast<double>(wait->count()) / 3600.0, cfg.rotation_ratio * 100,
               static_cast<double>(issued.count()) / 3600.0);
        sleep_interruptible(static_cast<long>(wait->count()));
    }

    if (!g_running) printf("\n[pki-provisioner] Caught signal, shutting down.\n");

    printf("[pki-provisioner] Total rotations: %d\n", rotation_count);
    return 0;
}
