// Tests for HttpClient.
// No local HTTPS server available — integration tests against
// public endpoints plus config and error-handling tests.

#include <gtest/gtest.h>

#include "v2xpki/http_client.hpp"

#include "canned_server.hpp"
#include "internal/redirect_policy.hpp"

#include <chrono>

using namespace v2xpki;
using v2xpki::test::CannedServer;
using v2xpki::test::too_many_requests;

TEST(HttpClientTest, ConstructDefaultConfig) {
    HttpClientConfig cfg;
    EXPECT_EQ(cfg.timeout, std::chrono::seconds{30});
    EXPECT_TRUE(cfg.verify_tls);
    EXPECT_TRUE(cfg.ca_bundle_path.empty());

    HttpClient client(cfg);
    SUCCEED();
}

TEST(HttpClientTest, ConstructCustomConfig) {
    HttpClientConfig cfg;
    cfg.timeout = std::chrono::seconds{5};
    cfg.verify_tls = false;
    cfg.ca_bundle_path = "/nonexistent/ca.pem";

    HttpClient client(cfg);
    SUCCEED();
}

TEST(HttpClientTest, GetInvalidUrl) {
    HttpClientConfig cfg;
    cfg.timeout = std::chrono::seconds{3};
    cfg.verify_tls = false;
    HttpClient client(cfg);

    auto resp = client.get("http://localhost:1/nonexistent");
    EXPECT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::Network);
}

TEST(HttpClientTest, GetMalformedUrl) {
    HttpClientConfig cfg;
    cfg.timeout = std::chrono::seconds{3};
    cfg.verify_tls = false;
    HttpClient client(cfg);

    auto resp = client.get("not-a-url");
    EXPECT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::Network);
}

TEST(HttpClientTest, PostInvalidUrl) {
    HttpClientConfig cfg;
    cfg.timeout = std::chrono::seconds{3};
    cfg.verify_tls = false;
    HttpClient client(cfg);

    std::vector<uint8_t> body = {0x01, 0x02, 0x03};
    auto resp = client.post("http://localhost:1/nonexistent", body);
    EXPECT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::Network);
}

TEST(HttpClientTest, PostEmptyBodyInvalid) {
    HttpClientConfig cfg;
    cfg.timeout = std::chrono::seconds{3};
    cfg.verify_tls = false;
    HttpClient client(cfg);

    std::vector<uint8_t> empty_body;
    auto resp = client.post("http://localhost:1/nonexistent", empty_body);
    EXPECT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::Network);
}

TEST(HttpClientTest, GetTimeout) {
    HttpClientConfig cfg;
    cfg.timeout = std::chrono::seconds{1};
    cfg.verify_tls = false;
    HttpClient client(cfg);

    // 192.0.2.1 is TEST-NET-1 (RFC 5737); should not respond
    auto resp = client.get("http://192.0.2.1:80/");
    EXPECT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::Network);
}

TEST(HttpClientTest, ResponseStruct) {
    HttpResponse resp;
    resp.status_code = 200;
    resp.body = {0x48, 0x65, 0x6C, 0x6C, 0x6F};
    resp.headers["Content-Type"] = "text/plain";

    EXPECT_EQ(resp.status_code, 200);
    EXPECT_EQ(resp.body.size(), 5u);
    EXPECT_EQ(resp.headers.count("Content-Type"), 1u);
    EXPECT_EQ(resp.headers["Content-Type"], "text/plain");
}

TEST(HttpClientTest, MultipleClients) {
    HttpClientConfig cfg1;
    cfg1.timeout = std::chrono::seconds{5};
    cfg1.verify_tls = false;

    HttpClientConfig cfg2;
    cfg2.timeout = std::chrono::seconds{10};
    cfg2.verify_tls = true;

    HttpClient client1(cfg1);
    HttpClient client2(cfg2);

    auto r1 = client1.get("http://localhost:1/test1");
    auto r2 = client2.get("http://localhost:1/test2");

    EXPECT_FALSE(r1.has_value());
    EXPECT_FALSE(r2.has_value());
}

TEST(HttpClientTest, PostCustomContentType) {
    HttpClientConfig cfg;
    cfg.timeout = std::chrono::seconds{3};
    cfg.verify_tls = false;
    HttpClient client(cfg);

    std::vector<uint8_t> body = {0x01};
    auto resp = client.post("http://localhost:1/", body, "application/octet-stream");
    EXPECT_FALSE(resp.has_value());
}

namespace {

HttpClientConfig local_config(unsigned retries, std::chrono::seconds max_retry_after) {
    HttpClientConfig cfg;
    cfg.timeout = std::chrono::seconds{5};
    cfg.verify_tls = false;
    cfg.max_retries = retries;
    cfg.retry_backoff = std::chrono::milliseconds{10};
    cfg.max_retry_after = max_retry_after;
    return cfg;
}

} // namespace

TEST(HttpClientTest, RetryAfterParsesDeltaSecondsInAnyCase) {
    HttpResponse r{429, {}, {{"retry-after", "7"}}};
    ASSERT_TRUE(retry_after(r).has_value());
    EXPECT_EQ(*retry_after(r), std::chrono::seconds{7});
    r.headers = {{"Retry-After", "0"}};
    EXPECT_EQ(retry_after(r), std::chrono::seconds{0});
}

TEST(HttpClientTest, RetryAfterIgnoresDatesAndGarbage) {
    HttpResponse r{429, {}, {{"Retry-After", "Wed, 21 Oct 2026 07:28:00 GMT"}}};
    EXPECT_FALSE(retry_after(r).has_value());
    r.headers = {{"Retry-After", "-3"}};
    EXPECT_FALSE(retry_after(r).has_value());
    r.headers = {{"Retry-After", "5s"}};
    EXPECT_FALSE(retry_after(r).has_value());
    r.headers = {};
    EXPECT_FALSE(retry_after(r).has_value());
}

TEST(HttpClientTest, ShortRetryAfterIsHonouredWithinTheRetryBudget) {
    CannedServer server(too_many_requests(1));
    HttpClient client(local_config(2, std::chrono::seconds{5}));
    auto start = std::chrono::steady_clock::now();
    auto resp = client.get(server.url());
    auto elapsed = std::chrono::steady_clock::now() - start;
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->status_code, 429);
    EXPECT_EQ(server.hits(), 3);
    EXPECT_GE(elapsed, std::chrono::seconds{2});
}

TEST(HttpClientTest, RetryAfterBeyondTheCapEndsTheRetries) {
    CannedServer server(too_many_requests(60));
    HttpClient client(local_config(2, std::chrono::seconds{5}));
    auto resp = client.get(server.url());
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->status_code, 429);
    EXPECT_EQ(server.hits(), 1);
    EXPECT_EQ(retry_after(*resp), std::chrono::seconds{60});
}

TEST(HttpClientTest, ZeroRetriesReturnsTheFirst429) {
    CannedServer server(too_many_requests(1));
    HttpClient client(local_config(0, std::chrono::seconds{5}));
    auto resp = client.get(server.url());
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(server.hits(), 1);
}

namespace {

std::string redirect_to(const std::string& location) {
    return "HTTP/1.1 302 Found\r\nLocation: " + location +
           "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
}

std::string body_without_length(size_t n) {
    return "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + std::string(n, 'x');
}

} // namespace

TEST(HttpClientTest, ABodyAtTheCapIsAccepted) {
    CannedServer server(test::ok(std::vector<uint8_t>(1024, 0x5A)));
    auto cfg = local_config(0, std::chrono::seconds{5});
    cfg.max_response_bytes = 1024;
    HttpClient client(cfg);
    auto resp = client.get(server.url());
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->body.size(), 1024u);
}

TEST(HttpClientTest, ADeclaredBodyOverTheCapIsRefusedAndNotRetried) {
    CannedServer server(test::ok(std::vector<uint8_t>(1025, 0x5A)));
    auto cfg = local_config(2, std::chrono::seconds{5});
    cfg.max_response_bytes = 1024;
    HttpClient client(cfg);
    auto resp = client.get(server.url());
    ASSERT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::ResponseTooLarge);
    EXPECT_EQ(server.hits(), 1);
}

TEST(HttpClientTest, AnUndeclaredBodyOverTheCapIsRefused) {
    CannedServer server(body_without_length(64 * 1024));
    auto cfg = local_config(0, std::chrono::seconds{5});
    cfg.max_response_bytes = 1024;
    HttpClient client(cfg);
    auto resp = client.get(server.url());
    ASSERT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::ResponseTooLarge);
}

TEST(HttpClientTest, AnHttpUrlFollowsARedirectToHttp) {
    CannedServer target(test::ok({0x01}));
    CannedServer server(redirect_to(target.url()));
    HttpClient client(local_config(0, std::chrono::seconds{5}));
    auto resp = client.get(server.url());
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->status_code, 200);
    EXPECT_EQ(target.hits(), 1);
}

TEST(HttpClientTest, ARedirectNeverLeavesHttpOrComesDownFromHttps) {
    EXPECT_TRUE(http::redirect_may_use_http("http://dc.example/getctl"));
    EXPECT_TRUE(http::redirect_may_use_http("HTTP://dc.example/getctl"));
    EXPECT_FALSE(http::redirect_may_use_http("https://dc.example/getctl"));
    EXPECT_FALSE(http::redirect_may_use_http("HTTPS://dc.example/getctl"));
    EXPECT_FALSE(http::redirect_may_use_http("ftp://dc.example/getctl"));
    EXPECT_FALSE(http::redirect_may_use_http("http:/"));
}

TEST(HttpClientTest, WithRedirectsOffTheRedirectIsReturned) {
    CannedServer target(test::ok({0x01}));
    CannedServer server(redirect_to(target.url()));
    auto cfg = local_config(0, std::chrono::seconds{5});
    cfg.max_redirects = 0;
    HttpClient client(cfg);
    auto resp = client.get(server.url());
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->status_code, 302);
    EXPECT_EQ(target.hits(), 0);
}

TEST(HttpClientTest, APostDoesNotFollowARedirect) {
    CannedServer target(test::ok({0x01}));
    CannedServer server(redirect_to(target.url()));
    HttpClient client(local_config(0, std::chrono::seconds{5}));
    auto resp = client.post(server.url(), {0x02});
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->status_code, 302);
    EXPECT_EQ(target.hits(), 0);
}

TEST(HttpClientTest, AnUnsupportedSchemeIsRefusedWithoutBeingFetched) {
    CannedServer target(test::ok({0x01}));
    const auto port = target.url().substr(0, target.url().rfind('/'));
    HttpClient client(local_config(0, std::chrono::seconds{5}));

    auto gopher = client.get("gopher" + port.substr(4) + "/_x");
    ASSERT_FALSE(gopher.has_value());
    EXPECT_EQ(gopher.error(), Error::UnsupportedScheme);
    EXPECT_EQ(target.hits(), 0);

    auto file = client.get("file:///etc/hostname");
    ASSERT_FALSE(file.has_value());
    EXPECT_EQ(file.error(), Error::UnsupportedScheme);
}

TEST(HttpClientTest, ARedirectToAnotherProtocolIsNotFollowed) {
    CannedServer target(test::ok({0x01}));
    const auto port = target.url().substr(0, target.url().rfind('/'));
    CannedServer server(redirect_to("ftp" + port.substr(4) + "/x"));
    HttpClient client(local_config(0, std::chrono::seconds{5}));
    auto resp = client.get(server.url());
    ASSERT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::UnsupportedScheme);
    EXPECT_EQ(target.hits(), 0);
}

namespace {

std::string ok_with_headers(size_t header_bytes) {
    std::string headers;
    for (size_t i = 0; headers.size() < header_bytes; ++i)
        headers += "X-" + std::to_string(i) + ": " + std::string(200, 'h') + "\r\n";
    return "HTTP/1.1 200 OK\r\n" + headers + "Content-Length: 1\r\nConnection: close\r\n\r\nx";
}

} // namespace

TEST(HttpClientTest, HeadersOverTheCapAreRefusedAsTooLarge) {
    CannedServer server(ok_with_headers(16 * 1024));
    auto cfg = local_config(2, std::chrono::seconds{5});
    cfg.max_header_bytes = 8 * 1024;
    HttpClient client(cfg);
    auto resp = client.get(server.url());
    ASSERT_FALSE(resp.has_value());
    EXPECT_EQ(resp.error(), Error::ResponseTooLarge);
    EXPECT_EQ(server.hits(), 1);
}

TEST(HttpClientTest, HeadersUnderTheCapAreKept) {
    CannedServer server(ok_with_headers(4 * 1024));
    auto cfg = local_config(0, std::chrono::seconds{5});
    cfg.max_header_bytes = 8 * 1024;
    HttpClient client(cfg);
    auto resp = client.get(server.url());
    ASSERT_TRUE(resp.has_value());
    EXPECT_EQ(resp->status_code, 200);
    EXPECT_GT(resp->headers.size(), 10u);
}
