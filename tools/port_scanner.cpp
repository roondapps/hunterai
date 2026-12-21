#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

using namespace std;

// Fungsi untuk mengecek satu port
void scan_port(string ip, int port) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in target;
    target.sin_family = AF_INET;
    target.sin_port = htons(port);
    inet_pton(AF_INET, ip.c_str(), &target.sin_addr);

    // Jika koneksi berhasil (port terbuka)
    if (connect(sock, (struct sockaddr*)&target, sizeof(target)) == 0) {
        cout << port << "\n"; // Cetak port
    }
    close(sock);
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        cout << "Usage: ./port_scanner <ip_address>\n";
        return 1;
    }
    string ip = argv[1];
    
    vector<thread> threads;
    // Memindai port 1 sampai 1000 (bisa diubah)
    for (int port = 1; port <= 1000; port++) {
        threads.push_back(thread(scan_port, ip, port));
        
        // Batasi 100 thread bersamaan agar RAM tidak penuh
        if (threads.size() >= 100) {
            for (auto& t : threads) t.join();
            threads.clear();
        }
    }

    for (auto& t : threads) t.join();
    return 0;
}
