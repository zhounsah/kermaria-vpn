/* LAB_ONLY : capture PCAP Ethernet bornée dans une VM de laboratoire. */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

struct pcap_header {
    unsigned int magic;
    unsigned short major, minor;
    int zone;
    unsigned int accuracy, snaplen, linktype;
};
struct pcap_record {
    unsigned int seconds, micros, captured, original;
};

int main(int argc, char **argv) {
    if (argc != 4 || strncmp(argv[1], "kvplab", 6) != 0) return 2;
    int seconds = atoi(argv[3]);
    if (seconds < 1 || seconds > 30) return 2;
    unsigned int index = if_nametoindex(argv[1]);
    if (index == 0) return 3;
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) return 4;
    struct sockaddr_ll address = {0};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ETH_P_ALL);
    address.sll_ifindex = (int)index;
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0) return 5;
    struct timeval timeout = {.tv_sec = 0, .tv_usec = 250000};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) return 6;
    FILE *output = fopen(argv[2], "wb");
    if (!output) return 7;
    struct pcap_header global = {0xa1b2c3d4u, 2, 4, 0, 0, 65535, 1};
    if (fwrite(&global, sizeof(global), 1, output) != 1) return 8;
    unsigned char frame[65535];
    time_t deadline = time(NULL) + seconds;
    unsigned int count = 0;
    while (time(NULL) < deadline && count < 500) {
        ssize_t size = recv(fd, frame, sizeof(frame), 0);
        if (size < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
            return 9;
        }
        if (size < 14) continue;
        struct timeval now;
        if (gettimeofday(&now, NULL) != 0) return 10;
        struct pcap_record record = {(unsigned int)now.tv_sec, (unsigned int)now.tv_usec,
                                     (unsigned int)size, (unsigned int)size};
        if (fwrite(&record, sizeof(record), 1, output) != 1 ||
            fwrite(frame, (size_t)size, 1, output) != 1) return 11;
        ++count;
    }
    fclose(output);
    close(fd);
    printf("LAB_ONLY : %u trames sur %s\n", count, argv[1]);
    return 0;
}
