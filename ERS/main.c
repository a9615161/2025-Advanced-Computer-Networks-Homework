#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <poll.h>      // 引入 poll
#include <errno.h>
#include <time.h>

#include "fill_packet.h"

// 取得本機 IP (用於填寫 IP Header Source)
void get_local_ip(char *ip_str) {
    int fd;
    struct ifreq ifr;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    // 這裡預設抓取 eth0 或 ens33，請根據你的 Ubuntu 環境調整
    // 或者可以遍歷介面，這裡為了簡化假設是 "eth0" 或作業系統預設路由介面
    // 為了作業安全，通常建議明確指定介面，但這裡先自動抓取第一個非 loopback
    
    struct ifconf ifc;
    char buf[1024];
    ifc.ifc_len = sizeof(buf);
    ifc.ifc_buf = buf;
    if (ioctl(fd, SIOCGIFCONF, &ifc) == -1) {
        perror("ioctl"); exit(1);
    }
    
    struct ifreq* it = ifc.ifc_req;
    const struct ifreq* const end = it + (ifc.ifc_len / sizeof(struct ifreq));
    
    int success = 0;
    for (; it != end; ++it) {
        if (strcmp(it->ifr_name, "lo") != 0) { // 跳過 Loopback
            strcpy(ifr.ifr_name, it->ifr_name);
            if (ioctl(fd, SIOCGIFADDR, &ifr) == 0) {
                strcpy(ip_str, inet_ntoa(((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr));
                success = 1;
                break;
            }
        }
    }
    if(!success) strcpy(ip_str, "127.0.0.1"); // Fallback
    close(fd);
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <hop-distance> <destination>\n", argv[0]);
        return 1;
    }

    int ttl = atoi(argv[1]);
    char *dst_ip_str = argv[2];
    char src_ip_str[INET_ADDRSTRLEN];
    get_local_ip(src_ip_str);

    // 1. 建立 Raw Socket (IPPROTO_ICMP 接收所有 ICMP)
    // 注意: 為了使用 IP_HDRINCL 自己填 IP Header，我們需要 IPPROTO_RAW
    int sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP); 
    if (sockfd < 0) {
        perror("socket error (run with sudo?)");
        return 1;
    }

    // 開啟 IP_HDRINCL，告訴 Kernel 我們會自己準備 IP Header
    int on = 1;
    if (setsockopt(sockfd, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) < 0) {
        perror("setsockopt IP_HDRINCL");
        return 1;
    }

    // 2. 準備封包
    myicmp *packet = (myicmp *)malloc(PACKET_SIZE);
    struct sockaddr_in dst_addr;
    memset(&dst_addr, 0, sizeof(dst_addr));
    dst_addr.sin_family = AF_INET;
    if (inet_pton(AF_INET, dst_ip_str, &dst_addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid destination IP\n");
        return 1;
    }

    memset(packet, 0, PACKET_SIZE);
    // 填寫 IP Header (注意傳入 TTL)
    fill_iphdr(&packet->ip_hdr, src_ip_str, dst_ip_str, ttl);
    // 填寫 ICMP Header (Seq = 1)
    fill_icmphdr(&packet->icmp_hdr, 1);

    // 3. 發送封包
    printf("Sending packet to %s with TTL=%d, ID=%d...\n", dst_ip_str, ttl, MY_CUSTOM_ID);
    if (sendto(sockfd, packet, PACKET_SIZE, 0, (struct sockaddr *)&dst_addr, sizeof(dst_addr)) < 0) {
        perror("sendto");
        return 1;
    }

    // 4. 使用 poll 等待回應
    struct pollfd pfd[1];
    pfd[0].fd = sockfd;
    pfd[0].events = POLLIN;

    int timeout_ms = 2000; // 2秒超時
    int ret = poll(pfd, 1, timeout_ms);

    if (ret == -1) {
        perror("poll error");
        return 1;
    } else if (ret == 0) {
        printf("Request timed out.\n"); // 處理無回應的情況
    } else {
        if (pfd[0].revents & POLLIN) {
            // 有資料進來
            char recv_buf[1024];
            struct sockaddr_in from_addr;
            socklen_t from_len = sizeof(from_addr);
            
            ssize_t n = recvfrom(sockfd, recv_buf, sizeof(recv_buf), 0, (struct sockaddr*)&from_addr, &from_len);
            if (n > 0) {
                // 解析回應
                struct ip *recv_ip = (struct ip *)recv_buf;
                int ip_len = recv_ip->ip_hl * 4;
                struct icmphdr *recv_icmp = (struct icmphdr *)(recv_buf + ip_len);

                char from_ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &from_addr.sin_addr, from_ip_str, INET_ADDRSTRLEN);

                // Case A: 收到 Echo Reply (Type 0) -> 到達目的地
                if (recv_icmp->type == ICMP_ECHOREPLY) {
                    if (ntohs(recv_icmp->un.echo.id) == MY_CUSTOM_ID) {
                        printf("ICMP Echo Reply from %s (Reached Destination)\n", from_ip_str);
                    }
                }
                // Case B: 收到 Time Exceeded (Type 11) -> 中途路由器
                else if (recv_icmp->type == ICMP_TIME_EXCEEDED) {
                    // 關鍵：解析 Payload 裡的原始封包
                    // Structure: [IP] [ICMP Type 11] [Unused 4 bytes] [Original IP Header] [Original ICMP Header (first 8 bytes)]
                    
                    // 1. 跳過目前的 ICMP Header (8 bytes)
                    unsigned char *payload = (unsigned char *)recv_icmp + 8;
                    
                    // 2. 這是 "原始" 的 IP Header
                    struct ip *inner_ip = (struct ip *)payload;
                    int inner_ip_len = inner_ip->ip_hl * 4;

                    // 3. 這是 "原始" 的 ICMP Header
                    struct icmphdr *inner_icmp = (struct icmphdr *)(payload + inner_ip_len);

                    // 4. 比對原始封包的 ID，確認這是不是我們剛剛送出去的那個 TTL 過期的封包
                    if (inner_icmp->type == ICMP_ECHO && ntohs(inner_icmp->un.echo.id) == MY_CUSTOM_ID) {
                        printf("ICMP Time Exceeded from %s (Hop %d router found)\n", from_ip_str, ttl);
                    } else {
                        printf("Received Time Exceeded from %s, but ID mismatch (noise packet)\n", from_ip_str);
                    }
                }
                else {
                    printf("Received ICMP Type %d Code %d from %s\n", recv_icmp->type, recv_icmp->code, from_ip_str);
                }
            }
        }
    }

    free(packet);
    close(sockfd);
    return 0;
}