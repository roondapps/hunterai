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

inline void configure_safe_http(CURL* curl, const std::string& url,
                                ResponseBuffer* response, long timeout_seconds = 8) {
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
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(curl, CURLOPT_ACCEPT_ENCODING, "");
}

}  // namespace hunterai
