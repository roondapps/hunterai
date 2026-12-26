#include <iostream>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <cerrno>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

using namespace std;

static mutex output_mutex;

static void scan_port(const string& ip, int port) {
    const int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return;
    const int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0 || fcntl(sock, F_SETFL, flags | O_NONBLOCK) < 0) {
        close(sock);
        return;
    }

    sockaddr_in target{};
    target.sin_family = AF_INET;
    target.sin_port = htons(static_cast<uint16_t>(port));
    if (inet_pton(AF_INET, ip.c_str(), &target.sin_addr) != 1) {
        close(sock);
        return;
    }

    int result = connect(sock, reinterpret_cast<sockaddr*>(&target), sizeof(target));
    bool open = result == 0;
    if (!open && errno == EINPROGRESS) {
        pollfd descriptor{sock, POLLOUT, 0};
        if (poll(&descriptor, 1, 500) > 0) {
            int socket_error = 0;
            socklen_t length = sizeof(socket_error);
            open = getsockopt(sock, SOL_SOCKET, SO_ERROR, &socket_error, &length) == 0
                   && socket_error == 0;
        }
    }
    close(sock);
    if (open) {
        lock_guard<mutex> guard(output_mutex);
        cout << port << "\n";
    }
}

int main(int argc, char* argv[]) {
    if (argc != 2) {
        cerr << "Usage: ./fast_scanner <validated_public_ipv4_address>\n";
        return 2;
    }
    in_addr parsed{};
    if (inet_pton(AF_INET, argv[1], &parsed) != 1) {
        cerr << "A validated public IPv4 address is required.\n";
        return 2;
    }

    const string ip = argv[1];
    vector<thread> workers;
    for (int port = 1; port <= 100; ++port) {
        workers.emplace_back(scan_port, ip, port);
        if (workers.size() >= 20) {
            for (auto& worker : workers) worker.join();
            workers.clear();
        }
    }
    for (auto& worker : workers) worker.join();
    return 0;
}
