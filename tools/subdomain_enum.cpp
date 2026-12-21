#include <iostream>
#include <string>
#include <regex>
#include <curl/curl.h>

using namespace std;

size_t WriteCallback(void* contents, size_t size, size_t nmemb, string* s) {
    s->append((char*)contents, size * nmemb);
    return size * nmemb;
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        cout << "Usage: ./subdomain_enum <domain>\n";
        return 1;
    }
    string domain = argv[1];
    string url = "https://crt.sh/?q=%25." + domain + "&output=json";
    
    CURL* curl = curl_easy_init();
    string readBuffer;
    
    if(curl) {
        curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
        curl_easy_setopt(curl, CURLOPT_USERAGENT, "Mozilla/5.0");
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        
        CURLcode res = curl_easy_perform(curl);
        
        if(res == CURLE_OK) {
            // Ekstrak semua "name_value" dari JSON menggunakan regex
            regex subdomain_regex("\"name_value\":\"([^\"]+)\"");
            auto begin = sregex_iterator(readBuffer.begin(), readBuffer.end(), subdomain_regex);
            auto end = sregex_iterator();
            
            regex valid_regex("^[a-zA-Z0-9][a-zA-Z0-9.-]*\\." + domain + "$");
            
            for (auto it = begin; it != end; ++it) {
                string sub = (*it)[1].str();
                
                // crt.sh sering mengembalikan multiple subdomain dipisah newline
                size_t pos = 0;
                while ((pos = sub.find("\\n")) != string::npos) {
                    string single = sub.substr(0, pos);
                    if (regex_match(single, valid_regex)) {
                        cout << single << "\n";
                    }
                    sub.erase(0, pos + 2);
                }
                if (regex_match(sub, valid_regex)) {
                    cout << sub << "\n";
                }
            }
        }
        curl_easy_cleanup(curl);
    }
    return 0;
}
