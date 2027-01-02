#pragma once

#include <curl/curl.h>
#include <algorithm>
#include <cstddef>
#include <string>

namespace hunterai {

constexpr std::size_t kMaxResponseBytes = 1024 * 1024;

struct ResponseBuffer {
    std::string body;
    bool limit_exceeded = false;
    curl_slist* resolve_entries = nullptr;

    ~ResponseBuffer() { curl_slist_free_all(resolve_entries); }
    ResponseBuffer() = default;
    ResponseBuffer(const ResponseBuffer&) = delete;
    ResponseBuffer& operator=(const ResponseBuffer&) = delete;
};

inline std::size_t bounded_write_callback(void* contents, std::size_t size,
                                          std::size_t count, void* userdata) {
    auto* buffer = static_cast<ResponseBuffer*>(userdata);
    if (size != 0 && count > static_cast<std::size_t>(-1) / size) return 0;
    const std::size_t bytes = size * count;
    if (bytes > kMaxResponseBytes - std::min(buffer->body.size(), kMaxResponseBytes)) {
        buffer->limit_exceeded = true;
        return 0;
    }
    buffer->body.append(static_cast<const char*>(contents), bytes);
    return bytes;
}

// Pin libcurl's connection to the IPv4 address validated by the Python worker.
// The URL hostname remains unchanged, preserving HTTP Host and TLS SNI checks.
inline bool configure_safe_http(CURL* curl, const std::string& url,
                                const std::string& pinned_ipv4,
                                ResponseBuffer* response,
                                long timeout_seconds = 8) {
    CURLU* parsed = curl_url();
    if (!parsed) return false;
    char* host = nullptr;
    char* port = nullptr;
    const CURLUcode parsed_result = curl_url_set(parsed, CURLUPART_URL, url.c_str(), 0);
    const CURLUcode host_result = parsed_result == CURLUE_OK
        ? curl_url_get(parsed, CURLUPART_HOST, &host, 0) : CURLUE_BAD_HANDLE;
    const CURLUcode port_result = parsed_result == CURLUE_OK
        ? curl_url_get(parsed, CURLUPART_PORT, &port, CURLU_DEFAULT_PORT) : CURLUE_BAD_HANDLE;
    if (parsed_result != CURLUE_OK || host_result != CURLUE_OK ||
        port_result != CURLUE_OK || !host || !port || pinned_ipv4.empty()) {
        curl_free(host);
        curl_free(port);
        curl_url_cleanup(parsed);
        return false;
    }

    // CURLOPT_RESOLVE uses HOST:PORT:ADDRESS. Bracket IPv6 URL hosts, although
    // the validated pin supplied by the worker is deliberately IPv4-only.
    std::string resolve_host(host);
    if (resolve_host.find(':') != std::string::npos &&
        !(resolve_host.size() >= 2 && resolve_host.front() == '[' &&
          resolve_host.back() == ']')) {
        resolve_host = "[" + resolve_host + "]";
    }
    const std::string entry = resolve_host + ":" + port + ":" + pinned_ipv4;
    curl_slist* updated = curl_slist_append(response->resolve_entries, entry.c_str());
    curl_free(host);
    curl_free(port);
    curl_url_cleanup(parsed);
    if (!updated) return false;
    response->resolve_entries = updated;

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_RESOLVE, response->resolve_entries);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, bounded_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, response);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_seconds);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "HunterAI-Authorized-Research/1.0");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 0L);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
    return true;
}

/*
 * For fixed third-party intelligence endpoints (currently crt.sh only).
 * Do not use this for an assessed target: target traffic must use the
 * pinned configure_safe_http overload above.
 */
inline void configure_safe_http_external(CURL* curl, const std::string& url,
                                         ResponseBuffer* response,
                                         long timeout_seconds = 8) {
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, bounded_write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, response);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 3L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_seconds);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "HunterAI-Authorized-Research/1.0");
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_MAXREDIRS, 0L);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https");
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
}

}  // namespace hunterai
