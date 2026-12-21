#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <curl/curl.h>

using namespace std;

mutex print_mutex;
string base_url_global;
string soft_404_body;
long soft_404_len = 0;

size_t WriteCallback(void* contents, size_t size, size_t nmemb, string* s) {
    s->append((char*)contents, size * nmemb);
    return size * nmemb;
}

void check_path(string path, string method) {
    CURL* curl = curl_easy_init();
    if(curl) {
        string url = base_url_global + "/" + path;
        string readBuffer;
        long http_code = 0;
        long body_len = 0;
        
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        
        if (method == "POST") {
            curl_easy_setopt(curl, CURLOPT_POST, 1L);
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "test=1");
        } else if (method != "GET") {
            curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
        }
        
        CURLcode res = curl_easy_perform(curl);
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        body_len = readBuffer.length();
        
        // Filter: Hanya laporkan jika status 200, 301, 302, 401, 403
        bool interesting_status = (http_code == 200 || http_code == 301 || http_code == 302 || http_code == 401 || http_code == 403);
        
        // Deteksi Soft 404 (Balasan 200 tapi ukurannya sama dengan halaman random)
        bool is_soft_404 = (http_code == 200 && soft_404_len > 0 && body_len > 0 && 
                            body_len >= (long)(soft_404_len * 0.95) && body_len <= (long)(soft_404_len * 1.05));
        
        if (interesting_status && !is_soft_404) {
            lock_guard<mutex> guard(print_mutex);
            cout << "[FOUND] [" << http_code << "] " << method << " " << url << " (Size: " << body_len << ")\n";
        }
        
        curl_easy_cleanup(curl);
    }
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        cout << "Usage: ./deep_recon <base_url> <wordlist.txt>\n";
        return 1;
    }
    base_url_global = argv[1];
    string wordlist_file = argv[2];
    
    curl_global_init(CURL_GLOBAL_DEFAULT);
    
    // 1. Baseline: Cek halaman random untuk deteksi Soft 404
    cout << "[*] Menganalisis Soft 404 baseline..." << endl;
    {
        CURL* curl = curl_easy_init();
        string dummy_url = base_url_global + "/" + "thispathshouldnotexist_" + to_string(rand() % 100000);
        string buf;
        curl_easy_setopt(curl, CURLOPT_URL, dummy_url.c_str());
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buf);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0");
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
        curl_easy_perform(curl);
        soft_404_len = buf.length();
        curl_easy_cleanup(curl);
    }
    cout << "[*] Baseline size (Soft 404): " << soft_404_len << " bytes" << endl;
    
    // 2. Baca Wordlist
    ifstream infile(wordlist_file);
    vector<string> paths;
    string line;
    while (getline(infile, line)) {
        if (!line.empty()) paths.push_back(line);
    }
    cout << "[*] Memuat " << paths.size() << " path dari wordlist." << endl;
    cout << "[*] Memulai Deep Recon..." << endl;
    
    // 3. Jalankan GET fuzzing paralel
    vector<thread> threads;
    for (const auto& path : paths) {
        threads.push_back(thread(check_path, path, "GET"));
        if (threads.size() >= 30) {
            for(auto& t : threads) t.join();
            threads.clear();
        }
    }
    for(auto& t : threads) t.join();
    threads.clear();
    
    // 4. Jalankan HTTP Method Testing (untuk metode selain GET)
    cout << "[*] Menguji HTTP Methods (PUT, DELETE, OPTIONS, TRACE) pada root..." << endl;
    vector<string> methods = {"PUT", "DELETE", "OPTIONS", "TRACE"};
    for (const auto& m : methods) {
        check_path("", m);
    }
    
    curl_global_cleanup();
    cout << "[*] Deep Recon selesai." << endl;
    return 0;
}
