#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <cstdlib>
#include "curl_safety.hpp"

using namespace std;

mutex print_mutex;
string base_url_global;\nstring pinned_ip_global;
size_t soft_404_len = 0;

static void check_path(const string& path) {
    CURL* curl = curl_easy_init();
    if (!curl) return;

    string normalized = path;
    while (!normalized.empty() && normalized.front() == '/') normalized.erase(0, 1);
    const string url = base_url_global + "/" + normalized;
    hunterai::ResponseBuffer response;
    if (!hunterai::configure_safe_http(curl, url, pinned_ip_global, &response, 8L)) {\n        curl_easy_cleanup(curl);\n        return;\n    }

    const CURLcode result = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    const size_t body_len = response.body.size();

    const bool interesting = result == CURLE_OK &&
        (status == 200 || status == 301 || status == 302 ||
         status == 401 || status == 403);
    const bool soft_404 = status == 200 && soft_404_len > 0 && body_len > 0 &&
        body_len >= static_cast<size_t>(soft_404_len * 0.95) &&
        body_len <= static_cast<size_t>(soft_404_len * 1.05);

    if (interesting && !soft_404) {
        lock_guard<mutex> guard(print_mutex);
        cout << "[FOUND] [" << status << "] GET " << url
             << " (Size: " << body_len << ")\n";
    }
    if (response.limit_exceeded) {
        lock_guard<mutex> guard(print_mutex);
        cerr << "[INFO] Response exceeded 1 MiB; skipped: " << url << "\n";
    }
    curl_easy_cleanup(curl);
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        cerr << "Usage: ./deep_recon <authorized_base_url> <wordlist.txt>\n";
        return 2;
    }
    base_url_global = argv[1];\n    pinned_ip_global = argv[2];
    if (base_url_global.rfind("http://", 0) != 0 &&
        base_url_global.rfind("https://", 0) != 0) {
        cerr << "Only HTTP(S) URLs are accepted.\n";
        return 2;
    }

    ifstream infile(argv[3]);
    if (!infile) {
        cerr << "Unable to open wordlist.\n";
        return 2;
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    cout << "[*] Checking soft-404 baseline...\n";
    {
        CURL* curl = curl_easy_init();
        if (curl) {
            const string dummy_url = base_url_global +
                "/hunterai_missing_path_baseline_739184";
            hunterai::ResponseBuffer response;
            if (hunterai::configure_safe_http(curl, dummy_url, pinned_ip_global, &response, 8L)) {\n                curl_easy_perform(curl);\n            }
            curl_easy_perform(curl);
            soft_404_len = response.body.size();
            curl_easy_cleanup(curl);
        }
    }

    vector<string> paths;
    string line;
    while (paths.size() < 250 && getline(infile, line)) {
        if (!line.empty() && line.size() <= 256 &&
            line.find("..") == string::npos &&
            line.find('\\') == string::npos &&
            line.find('?') == string::npos &&
            line.find('#') == string::npos) {
            paths.push_back(line);
        }
    }
    cout << "[*] Loaded " << paths.size() << " safe path candidates.\n";
    cout << "[*] Starting bounded GET-only discovery.\n";
    vector<thread> workers;
    for (const auto& path : paths) {
        workers.emplace_back(check_path, path);
        if (workers.size() >= 10) {
            for (auto& worker : workers) worker.join();
            workers.clear();
        }
    }
    for (auto& worker : workers) worker.join();

    curl_global_cleanup();
    cout << "[*] Deep recon completed. Findings are discovery signals only.\n";
    return 0;
}
