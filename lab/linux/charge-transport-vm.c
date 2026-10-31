/* LAB_ONLY : charge TCP/UDP de laboratoire, adresses explicites uniquement. */
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
int main(int argc, char **argv) {
    if (argc != 5 || (strcmp(argv[1], "server") && strcmp(argv[1], "client")) || (strcmp(argv[2], "tcp") && strcmp(argv[2], "udp"))) return 2;
    int udp = !strcmp(argv[2], "udp"), server = !strcmp(argv[1], "server");
    struct in_addr ip; if (inet_pton(AF_INET, argv[3], &ip) != 1 || (ntohl(ip.s_addr) & 0xffffff00u) != 0xc0000200u) return 2;
    int port = atoi(argv[4]); if (port < 1024 || port > 65535) return 2;
    struct sockaddr_in address = { .sin_family=AF_INET, .sin_port=htons((unsigned short)port), .sin_addr=ip };
    int fd = socket(AF_INET, udp ? SOCK_DGRAM : SOCK_STREAM, 0); if (fd < 0) return 3;
    int timeout_sec = 3;
    const char *timeout_env = getenv("KVP_LAB_TCP_TIMEOUT");
    if (timeout_env && !udp) { timeout_sec = atoi(timeout_env); if (timeout_sec < 3 || timeout_sec > 60) return 2; }
    struct timeval tv = { .tv_sec=timeout_sec }; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)); setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    unsigned char buf[1400]; memset(buf, 0x5a, sizeof(buf)); long bytes = 0, packets = 0; double start = now(), first = 0, last = 0; int failed = 0;
    if (server) {
        if (bind(fd, (struct sockaddr *)&address, sizeof(address))) { perror("bind"); return 4; }
        if (!udp) { if (listen(fd, 1)) return 4; int peer = accept(fd, NULL, NULL); if (peer < 0) return 4; close(fd); fd = peer; setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)); }
        start = now();
        for (;;) { ssize_t n = recv(fd, buf, sizeof(buf), 0); if (n <= 0) { if (n < 0 && (!udp || (errno != EAGAIN && errno != EWOULDBLOCK))) failed = 1; break; } last = now(); if (!first) first = last; bytes += n; packets++; }
    } else {
        if (connect(fd, (struct sockaddr *)&address, sizeof(address))) { perror("connect"); return 5; }
        start = now();
        int count = udp ? 500 : 2048;
        for (int i=0;i<count;i++) {
            size_t amount = (!udp && getenv("KVP_LAB_SLOW_TCP")) ? sizeof(buf) : 1024;
            size_t off=0; while (off < amount) { ssize_t n = send(fd, buf+off, amount-off, 0); if (n <= 0) { perror("send"); failed = 1; goto done; } off += (size_t)n; bytes += n; }
            packets++;
            if (!udp && getenv("KVP_LAB_SLOW_TCP")) {
                if (i == 0) { FILE *marker = fopen("/tmp/kvp-tcp-active", "w"); if (!marker) return 6; fclose(marker); }
                struct timespec delay = { .tv_nsec=5000000 }; nanosleep(&delay, NULL);
            }
            if (udp) { struct timespec delay = { .tv_nsec=2000000 }; nanosleep(&delay, NULL); }
        }
    }
done:
    { double sec=now()-start, active=last-first; printf("role=%s proto=%s bytes=%ld packets=%ld elapsed_s=%.6f mbps=%.4f active_receive_s=%.6f active_receive_mbps=%.4f clk_tck=%ld\n", argv[1],argv[2],bytes,packets,sec,sec > 0 ? bytes*8.0/sec/1000000.0 : 0.0,active,active > 0 ? bytes*8.0/active/1000000.0 : 0.0,sysconf(_SC_CLK_TCK)); }
    close(fd); return failed;
}
