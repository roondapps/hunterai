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

    if (connect(sock, (struct sockaddr*)&target, sizeof(target)) == 0) {
        cout << port << "\n"; // Cetak port jika terbuka
    }
    close(sock);
}

int main(int argc, char* argv[]) {
    if (argc != 2) return 1;
    string ip = argv[1];
    
    vector<thread> threads;
    for (int port = 1; port <= 100; port++) { // Cek port 1-100 (bisa diubah)
        threads.push_back(thread(scan_port, ip, port));
    }

    for (auto& t : threads) t.join();
    return 0;
}
