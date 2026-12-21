#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <curl/curl.h>

using namespace std;

mutex print_mutex;

// Callback untuk menangkap respons body (opsional)
size_t WriteCallback(void* contents, size_t size, size_t nmemb, string* s) {
    s->append((char*)contents, size * nmemb);
    return size * nmemb;
}

// Fungsi yang dijalankan oleh setiap thread
void check_url(string base_url, string path) {
    CURL* curl = curl_easy_init();
    if(curl) {
        string url = base_url + "/" + path;
        string readBuffer;
        
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L); // Timeout 5 detik
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L); // Jangan ikuti redirect
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0 (Windows NT 10.0; Win64; x64)");
        
        CURLcode res = curl_easy_perform(curl);
        long http_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        
        // Jika status 200 OK atau 403 Forbidden (indikasi file/folder ada)
        if(res == CURLE_OK && (http_code == 200 || http_code == 403 || http_code == 301)) {
            lock_guard<mutex> guard(print_mutex);
            cout << "[" << http_code << "] " << url << "\n";
        }
        curl_easy_cleanup(curl);
    }
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        cout << "Usage: ./fast_fuzzer <url> <wordlist.txt>\n";
        return 1;
    }
    string base_url = argv[1];
    string wordlist_file = argv[2];
    
    ifstream infile(wordlist_file);
    string line;
    vector<thread> threads;
    
    curl_global_init(CURL_GLOBAL_DEFAULT);
    
    while (getline(infile, line)) {
        if(!line.empty()) {
            threads.push_back(thread(check_url, base_url, line));
        }
        // Batasi 50 thread berjalan bersamaan agar server tidak down
        if(threads.size() >= 50) {
            for(auto& t : threads) t.join();
            threads.clear();
        }
    }
    
    // Selesaikan sisa thread
    for(auto& t : threads) t.join();
    curl_global_cleanup();
    return 0;
}
