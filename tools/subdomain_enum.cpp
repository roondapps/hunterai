#include <iostream>
#include <regex>
#include <string>
#include "curl_safety.hpp"

using namespace std;

int main(int argc, char* argv[]) {
    if (argc != 2) {
        cerr << "Usage: ./subdomain_enum <authorized_domain>\n";
        return 2;
    }
    const string domain = argv[1];
    const regex domain_pattern(R"(^[A-Za-z0-9.-]+$)");
    if (!regex_match(domain, domain_pattern) ||
        domain.find("..") != string::npos ||
        domain.front() == '.' || domain.back() == '.') {
        cerr << "Invalid domain format.\n";
        return 2;
    }

    const string url = "https://crt.sh/?q=%25." + domain + "&output=json";
    curl_global_init(CURL_GLOBAL_DEFAULT);
    CURL* curl = curl_easy_init();
    if (!curl) {
        curl_global_cleanup();
        return 1;
    }

    hunterai::ResponseBuffer response;
    hunterai::configure_safe_http_external(curl, url, &response, 15L);
    const CURLcode result = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    if (result != CURLE_OK || status < 200 || status >= 300 ||
        response.limit_exceeded) {
        cerr << "Certificate-transparency lookup failed or exceeded 1 MiB.\n";
        curl_easy_cleanup(curl);
        curl_global_cleanup();
        return 1;
    }

    const regex name_value(R"json("name_value"\s*:\s*"([^"]+)")json");
    const regex valid_name(R"(^[A-Za-z0-9][A-Za-z0-9.-]*$)");
    const string suffix = "." + domain;
    auto begin = sregex_iterator(response.body.begin(), response.body.end(), name_value);
    auto end = sregex_iterator();
    for (auto it = begin; it != end; ++it) {
        string names = (*it)[1].str();
        size_t start = 0;
        while (start <= names.size()) {
            const size_t pos = names.find("\\n", start);
            const string candidate = names.substr(start, pos == string::npos ? pos : pos - start);
            const bool in_domain = candidate.size() > suffix.size() &&
                candidate.compare(candidate.size() - suffix.size(), suffix.size(), suffix) == 0;
            if (in_domain && regex_match(candidate, valid_name)) cout << candidate << "\n";
            if (pos == string::npos) break;
            start = pos + 2;
        }
    }

    curl_easy_cleanup(curl);
    curl_global_cleanup();
    return 0;
}
