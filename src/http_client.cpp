#include "v2xpki/http_client.hpp"

#include "internal/redirect_policy.hpp"

#include <curl/curl.h>

#include <cctype>
#include <charconv>
#include <chrono>
#include <cstring>
#include <mutex>
#include <thread>

namespace v2xpki {

namespace {

struct BodySink {
    std::vector<uint8_t> *body;
    std::size_t max_bytes;
    bool overflow;
};

size_t write_callback(char *ptr, size_t size, size_t nmemb, void *userdata) {
    auto *sink = static_cast<BodySink *>(userdata);
    size_t total = size * nmemb;
    if (total > sink->max_bytes - sink->body->size()) {
        sink->overflow = true;
        return 0;
    }
    sink->body->insert(sink->body->end(), ptr, ptr + total);
    return total;
}

struct HeaderSink {
    std::map<std::string, std::string> *headers;
    std::size_t max_bytes;
    std::size_t used;
    bool overflow;
};

size_t header_callback(char *ptr, size_t size, size_t nmemb, void *userdata) {
    auto *sink = static_cast<HeaderSink *>(userdata);
    size_t total = size * nmemb;
    if (total > sink->max_bytes - sink->used) {
        sink->overflow = true;
        return 0;
    }
    sink->used += total;
    auto *headers = sink->headers;
    std::string line(ptr, total);

    auto colon = line.find(':');
    if (colon != std::string::npos) {
        auto key = line.substr(0, colon);
        auto val = line.substr(colon + 1);
        // trim whitespace
        while (!val.empty() && (val.front() == ' ' || val.front() == '\t'))
            val.erase(val.begin());
        while (!val.empty() && (val.back() == '\r' || val.back() == '\n'))
            val.pop_back();
        (*headers)[key] = val;
    }
    return total;
}

// transient network conditions.
bool is_transient(CURLcode c) {
    switch (c) {
        case CURLE_COULDNT_CONNECT:
        case CURLE_COULDNT_RESOLVE_HOST:
        case CURLE_COULDNT_RESOLVE_PROXY:
        case CURLE_OPERATION_TIMEDOUT:
        case CURLE_GOT_NOTHING:
        case CURLE_SEND_ERROR:
        case CURLE_RECV_ERROR:
        case CURLE_PARTIAL_FILE: return true;
        default: return false;
    }
}

// Apply the shared TLS/timeout/redirect options from cfg to an easy handle.
void apply_common_opts(CURL *curl, const HttpClientConfig &cfg, const std::string &url) {
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, header_callback);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, static_cast<long>(cfg.timeout.count()));
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, static_cast<long>(cfg.connect_timeout.count()));
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, cfg.max_redirects > 0 ? 1L : 0L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, static_cast<long>(cfg.max_redirects));
    const bool http_ok = http::redirect_may_use_http(url);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, http_ok ? "http,https" : "https");
#else
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS, static_cast<long>(CURLPROTO_HTTP | CURLPROTO_HTTPS));
    const long protocols = http_ok ? (CURLPROTO_HTTP | CURLPROTO_HTTPS) : CURLPROTO_HTTPS;
    curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS, protocols);
#endif
    curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE,
                     static_cast<curl_off_t>(cfg.max_response_bytes));
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "v2xpki/0.1");

    if (cfg.verify_tls) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
        if (!cfg.ca_bundle_path.empty()) {
            curl_easy_setopt(curl, CURLOPT_CAINFO, cfg.ca_bundle_path.c_str());
        }
    } else {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    }
}

// Run a configured easy handle, retrying transient failures (network errors,
// HTTP 5xx, HTTP 429) with exponential backoff. The handle is reused across
// attempts (curl reuses the connection). Returns nullopt only if no response
// was ever obtained.
Result<HttpResponse> perform_with_retry(CURL *curl, const HttpClientConfig &cfg) {
    HttpResponse resp;
    for (unsigned attempt = 0;; ++attempt) {
        resp.body.clear();
        resp.headers.clear();
        resp.status_code = 0;
        BodySink sink{&resp.body, cfg.max_response_bytes, false};
        HeaderSink header_sink{&resp.headers, cfg.max_header_bytes, 0, false};
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &header_sink);

        CURLcode res = curl_easy_perform(curl);
        const bool too_large = sink.overflow || header_sink.overflow;
        if (too_large || res == CURLE_FILESIZE_EXCEEDED) return Error::ResponseTooLarge;
        if (res == CURLE_UNSUPPORTED_PROTOCOL) return Error::UnsupportedScheme;
        if (res == CURLE_OK) {
            long code = 0;
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
            resp.status_code = static_cast<int>(code);
            // Retry only server-side transients; success and client errors are final.
            if (resp.status_code < 500 && resp.status_code != 429) return resp;
        } else if (!is_transient(res)) {
            return Error::Network; // permanent (TLS, malformed URL, ...)
        }

        if (attempt >= cfg.max_retries) break;
        std::chrono::milliseconds wait = cfg.retry_backoff * (1u << attempt);
        if (auto asked = retry_after(resp)) {
            if (*asked > cfg.max_retry_after) break;
            wait = *asked;
        }
        std::this_thread::sleep_for(wait);
    }
    // Retries exhausted: return the last response if we got one, else nullopt.
    return resp.status_code != 0 ? Result<HttpResponse>(resp)
                                 : Result<HttpResponse>(Error::Network);
}

}

std::optional<std::chrono::seconds> retry_after(const HttpResponse &resp) {
    for (const auto &[name, value] : resp.headers) {
        if (name.size() != 11) continue;
        bool match = true;
        for (size_t i = 0; i < name.size() && match; ++i)
            match = std::tolower(static_cast<unsigned char>(name[i])) == "retry-after"[i];
        if (!match) continue;
        long long secs = 0;
        auto r = std::from_chars(value.data(), value.data() + value.size(), secs);
        if (r.ec != std::errc{} || r.ptr != value.data() + value.size() || secs < 0) return {};
        return std::chrono::seconds{secs};
    }
    return {};
}

struct HttpClient::Impl {
    HttpClientConfig config;
};

HttpClient::HttpClient(const HttpClientConfig &cfg)
    : impl_(std::make_unique<Impl>(Impl{cfg})) {
    static std::once_flag curl_once;
    std::call_once(curl_once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

HttpClient::~HttpClient() = default;

Result<HttpResponse> HttpClient::get(const std::string &url) {
    CURL *curl = curl_easy_init();
    if (!curl) return Error::Network;

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    apply_common_opts(curl, impl_->config, url);

    auto resp = perform_with_retry(curl, impl_->config);
    curl_easy_cleanup(curl);
    return resp;
}

Result<HttpResponse> HttpClient::post(const std::string &url, const std::vector<uint8_t> &body,
                                      const std::string &content_type) {

    CURL *curl = curl_easy_init();
    if (!curl) return Error::Network;

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.data());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    apply_common_opts(curl, impl_->config, url);
    // A 301/302 may turn the POST into a GET.
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);

    struct curl_slist *headers = nullptr;
    std::string ct_header = "Content-Type: " + content_type;
    headers = curl_slist_append(headers, ct_header.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);

    auto resp = perform_with_retry(curl, impl_->config);

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return resp;
}

} // namespace v2xpki
