#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include "curl_safety.hpp"

using namespace std;

static void check_url(const string& base_url, const string& pinned_ip, const string& path) {
    string safe_path = path;
    while (!safe_path.empty() && safe_path.front() == '/') safe_path.erase(0, 1);
    if (safe_path.size() > 256 || safe_path.find("..") != string::npos ||
        safe_path.find('\\') != string::npos ||
        safe_path.find('?') != string::npos || safe_path.find('#') != string::npos) return;

    CURL* curl = curl_easy_init();
    if (!curl) return;
    const string url = base_url + "/" + safe_path;
    hunterai::ResponseBuffer response;
    if (!hunterai::configure_safe_http(curl, url, pinned_ip, &response, 8L)) {
        curl_easy_cleanup(curl);
        return;
    }
    const CURLcode result = curl_easy_perform(curl);
    long status = 0;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
    if (result == CURLE_OK && !response.limit_exceeded &&
        (status == 200 || status == 301 || status == 403)) {
        cout << "[" << status << "] " << url << "
";
    }
    curl_easy_cleanup(curl);
}

int main(int argc, char* argv[]) {
    if (argc != 4) {
        cerr << "Usage: ./fast_fuzzer <authorized_base_url> <validated_public_ipv4> <wordlist.txt>
";
        return 2;
    }
    const string base_url = argv[1];
    const string pinned_ip = argv[2];
    if (base_url.rfind("http://", 0) != 0 &&
        base_url.rfind("https://", 0) != 0) {
        cerr << "Only HTTP(S) URLs are accepted.
";
        return 2;
    }
    ifstream infile(argv[3]);
    if (!infile) {
        cerr << "Unable to open wordlist.
";
        return 2;
    }

    vector<string> paths;
    string line;
    while (paths.size() < 250 && getline(infile, line)) {
        if (!line.empty()) paths.push_back(line);
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    // A fixed worker batch bounds both target load and process resources.
    vector<thread> workers;
    for (const auto& path : paths) {
        workers.emplace_back(check_url, base_url, pinned_ip, path);
        if (workers.size() >= 10) {
            for (auto& worker : workers) worker.join();
            workers.clear();
        }
    }
    for (auto& worker : workers) worker.join();
    curl_global_cleanup();
    return 0;
}
