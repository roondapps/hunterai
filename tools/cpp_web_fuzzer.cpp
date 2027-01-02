#include <curl/curl.h>
#include <iostream>
#include <string>
#include <vector>
#include "curl_safety.hpp"

using namespace std;

static bool check_reflection(const string& base_url, const string& pinned_ip, const string& param) {
    CURL* curl = curl_easy_init();
    if (!curl) return false;

    const string marker = "HUNTERAI_SAFE_REFLECTION_CHECK";
    char* encoded_param = curl_easy_escape(curl, param.c_str(), 0);
    char* encoded_marker = curl_easy_escape(curl, marker.c_str(), 0);
    if (!encoded_param || !encoded_marker) {
        if (encoded_param) curl_free(encoded_param);
        if (encoded_marker) curl_free(encoded_marker);
        curl_easy_cleanup(curl);
        return false;
    }

    string url = base_url + (base_url.find('?') == string::npos ? "?" : "&") +
                 encoded_param + "=" + encoded_marker;
    curl_free(encoded_param);
    curl_free(encoded_marker);

    hunterai::ResponseBuffer response;
    if (!hunterai::configure_safe_http(curl, url, pinned_ip, &response, 8L)) {
        curl_easy_cleanup(curl);
        return false;
    }
    const CURLcode result = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);

    const bool reflected = result == CURLE_OK &&
                           response.body.find(marker) != string::npos;
    if (reflected) {
        cout << "[REVIEW] Reflected inert marker | Param: " << param
             << " | HTTP: " << status
             << " | Manual context/encoding review required.\n";
    } else if (response.limit_exceeded) {
        cerr << "[INFO] Response exceeded 1 MiB; skipped: " << param << "\n";
    } else if (result != CURLE_OK) {
        cerr << "[INFO] Request skipped for " << param << ": "
             << curl_easy_strerror(result) << "\n";
    }

    curl_easy_cleanup(curl);
    return reflected;
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        cerr << "Usage: ./cpp_web_fuzzer <authorized_base_url> <validated_public_ipv4>\n";
        return 2;
    }

    const string base_url = argv[1];
    const string pinned_ip = argv[2];
    if (base_url.rfind("http://", 0) != 0 &&
        base_url.rfind("https://", 0) != 0) {
        cerr << "Only HTTP(S) URLs are accepted.\n";
        return 2;
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    cout << "[*] Safe reflection review started (inert marker only).\n";
    for (const string& param : vector<string>{"q", "search", "id"}) {
        check_reflection(base_url, pinned_ip, param);
    }
    curl_global_cleanup();
    cout << "[*] Safe reflection review completed. Signals require human verification.\n";
    return 0;
}
