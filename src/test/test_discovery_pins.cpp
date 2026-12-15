// Trust discovery with a pinned TLM and root.

#include <gtest/gtest.h>

#include "canned_server.hpp"

#include "v2xpki/facade.hpp"

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace v2xpki;

namespace {

constexpr const char* kTlmHid8 = "8FFE810BDB0D71E6";

std::vector<uint8_t> fixture(const std::string& name) {
    std::ifstream f(std::string(FIXTURE_DIR) + "/" + name, std::ios::binary);
    return {std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()};
}

std::string tlm_response() { return test::ok(fixture("l0-tlm-8FFE810BDB0D71E6.coer")); }
std::string ectl_response() { return test::ok(fixture("l0-ectl-8FFE810BDB0D71E6.coer")); }

PkiClientConfig config_for(const test::CannedServer& server) {
    PkiClientConfig cfg;
    cfg.tlm_url = server.url();
    cfg.tlm_hid8 = kTlmHid8;
    cfg.keystore_dir = (std::filesystem::temp_directory_path() / "pki_discovery_pins").string();
    cfg.timeout = std::chrono::seconds{5};
    cfg.verify_tls = false;
    cfg.http_max_retries = 0;
    return cfg;
}

} // namespace

TEST(DiscoveryPins, PinnedTlmGoesOnToTheEctl) {
    test::CannedServer server(tlm_response());
    PkiClient client(config_for(server));

    EXPECT_FALSE(client.discover_trust().has_value());
    EXPECT_EQ(server.hits(), 2);
}

TEST(DiscoveryPins, AnotherTlmStopsDiscovery) {
    test::CannedServer server(tlm_response());
    auto cfg = config_for(server);
    cfg.tlm_hid8 = "8FFE810BDB0D71E7";
    PkiClient client(cfg);

    auto topo = client.discover_trust();
    ASSERT_FALSE(topo.has_value());
    EXPECT_EQ(topo.error(), Error::Protocol);
    EXPECT_EQ(server.hits(), 1);
}

TEST(DiscoveryPins, MalformedPinFetchesNothing) {
    test::CannedServer server(tlm_response());
    auto cfg = config_for(server);
    cfg.rca_hid8 = "23A98E90885FE2";
    PkiClient client(cfg);

    auto topo = client.discover_trust();
    ASSERT_FALSE(topo.has_value());
    EXPECT_EQ(topo.error(), Error::InvalidArgument);
    EXPECT_EQ(server.hits(), 0);
}

TEST(DiscoveryPins, RootAbsentFromTheEctlFetchesNoCtl) {
    test::CannedServer server({tlm_response(), ectl_response()});
    auto cfg = config_for(server);
    cfg.rca_hid8 = "0000000000000000";
    PkiClient client(cfg);

    auto topo = client.discover_trust();
    ASSERT_FALSE(topo.has_value());
    EXPECT_EQ(topo.error(), Error::NotFound);
    EXPECT_EQ(server.hits(), 2);
}

TEST(DiscoveryPins, CrlOfAPinnedRootNeedsItsListedDc) {
    test::CannedServer server(tlm_response());
    auto cfg = config_for(server);
    cfg.rca_hid8 = "23A98E90885FE2D3";
    PkiClient client(cfg);

    const HashedId8 rca = {0x23, 0xA9, 0x8E, 0x90, 0x88, 0x5F, 0xE2, 0xD3};
    auto crl = client.fetch_crl(rca);
    ASSERT_FALSE(crl.has_value());
    EXPECT_EQ(crl.error(), Error::NotFound);
    EXPECT_EQ(server.hits(), 0);
}
