#include <netinet/if_ether.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <signal.h>
#include <errno.h>
#include <sys/time.h>

#include "./arp.h" 

#define DEVICE_NAME "eth0"

//volatile sig_atomic_t keep_running = 1;
#define keep_running 1
// --- 函數原型 (Prototypes for main.c) ---
void handle_sigint(int sig);
static int parse_ip(const char *ip_str, unsigned char *ip_bytes);
static int parse_mac(const char *mac_str, unsigned char *mac_bytes);
static int get_if_index(int sock, const char *if_name);
static int get_my_mac(int sock, const char *if_name, unsigned char *mac_bytes);
static int get_my_ip(int sock, const char *if_name, unsigned char *ip_bytes);
void print_mac_addr(unsigned char *addr);
void print_ip_addr(unsigned char *addr);
void print_arp_packet(struct ether_arp *arp);
void show_help(void);
void capture_arp(const char *if_name, char *filter_ip_str);
int send_arp_reply(const char *if_name, const char *mac_str, const char *ip_str);
void query_arp(const char *if_name, const char *ip_str);
/*
void handle_sigint(int sig) {
    keep_running = 0; // 告訴主迴圈該停止了
	printf("stopping the program\n");
}
*/

// --- 輔助函數 (Parsing & Getters) ---
static int parse_ip(const char *ip_str, unsigned char *ip_bytes) {
    // inet_pton 成功回傳 1
    if (inet_pton(AF_INET, ip_str, ip_bytes) == 1) {
        return 0;
    }
    return -1;
}
static int parse_mac(const char *mac_str, unsigned char *mac_bytes) {
    if (sscanf(mac_str, "%02hhx:%02hhx:%02hhx:%02hhx:%02hhx:%02hhx",
               &mac_bytes[0], &mac_bytes[1], &mac_bytes[2],
               &mac_bytes[3], &mac_bytes[4], &mac_bytes[5]) == 6) {
        return 0;
    }
    return -1;
}
static int get_if_index(int sock, const char *if_name) {
    struct ifreq req;
    strncpy(req.ifr_name, if_name, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFINDEX, &req) < 0) {
        perror("ioctl SIOCGIFINDEX error");
        return -1;
    }
    return req.ifr_ifindex;
}
static int get_my_mac(int sock, const char *if_name, unsigned char *mac_bytes) {
    struct ifreq req;
    strncpy(req.ifr_name, if_name, IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFHWADDR, &req) < 0) {
        perror("ioctl SIOCGIFHWADDR error");
        return -1;
    }
    memcpy(mac_bytes, req.ifr_hwaddr.sa_data, ETH_ALEN);
    return 0;
}
static int get_my_ip(int sock, const char *if_name, unsigned char *ip_bytes) {
    struct ifreq req;
    strncpy(req.ifr_name, if_name, IFNAMSIZ - 1);
    req.ifr_addr.sa_family = AF_INET;
    if (ioctl(sock, SIOCGIFADDR, &req) < 0) {
        perror("ioctl SIOCGIFADDR error");
        return -1;
    }
    struct sockaddr_in *sin = (struct sockaddr_in *)&req.ifr_addr;
    memcpy(ip_bytes, &sin->sin_addr, 4);
    return 0;
}
void print_mac_addr(unsigned char *addr) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
}
void print_ip_addr(unsigned char *addr) {
    struct in_addr ip_addr;
    memcpy(&ip_addr, addr, 4);
    printf("%s", inet_ntoa(ip_addr));
}
void print_arp_packet(struct ether_arp *arp) {
    printf("--- ARP Packet ---\n");
    
    // 印出 Opcode (Request 或 Reply)
    int op = ntohs(arp->ea_hdr.ar_op);
    printf("  Opcode: %s (%d)\n",
           (op == ARPOP_REQUEST) ? "Request" :
           (op == ARPOP_REPLY)   ? "Reply" : "Other",
           op);

    // 印出發送方 (Sender)
    printf("  Sender MAC: ");
    print_mac_addr(arp->arp_sha);
    printf("\n");
    printf("  Sender IP:  ");
    print_ip_addr(arp->arp_spa);
    printf("\n");

    // 印出目標方 (Target)
    printf("  Target MAC: ");
    print_mac_addr(arp->arp_tha);
    printf("\n");
    printf("  Target IP:  ");
    print_ip_addr(arp->arp_tpa);
    printf("\n");

    printf("--------------------\n\n");
}
// --- 幫助 ---
void show_help() {
    printf("Usage: ./arp [options]\n\n");
    printf("Options:\n");
    printf("  -help      			Show this help message.\n");
    printf("  -l -a      			Listen and show all captured ARP packets.\n");
    printf("  -l <ip>				Filter and capture specific ARP packets.\n");
    printf("  -q <ip>       Querry mac for a specific ip.\n");
	printf("  <ip> <mac>    Reply to queries for <ip> with <mac>\n");
    printf("\n(Note: All commands require root/sudo privileges)\n");	
}

void capture_arp(const char *if_name,char *filter_ip_str) {
    int sockfd_recv;
    unsigned char buffer[1500];
    ssize_t recv_len;
    
    struct ethhdr *eth;
    struct ether_arp *arp;

    // --- 過濾器設定 ---
    int is_filtering = 0;           // 是否啟用過濾模式
    unsigned char filter_ip_bytes[4]; // 用於儲存要過濾的 IP (二進位)
    
    if (filter_ip_str != NULL) {
        // 如果傳入了 IP 字串，表示要啟用過濾模式
        is_filtering = 1;
        
        // 使用 inet_pton 將字串 IP 轉換為 4-byte 的二進位格式
        // 1 = 成功, 0 = 格式錯誤, -1 = 系統錯誤
        if (inet_pton(AF_INET, filter_ip_str, filter_ip_bytes) != 1) {
            fprintf(stderr, "Error: Invalid IP address format '%s'.\n", filter_ip_str);
            exit(1);
        }
        printf("Filtering for IP: %s\n", filter_ip_str);
    } else {
        // filter_ip_str 是 NULL，表示不進行過濾
        printf("Listening for all ARP packets... (Press Ctrl+C to stop)\n");
    }
    // --- 過濾器設定完畢 ---


    // 1. 建立 Raw Socket
    if ((sockfd_recv = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0) {
        perror("open recv socket error");
        exit(1);
    }

    // 2. 進入無限迴圈來接收封包
    while (keep_running) {
        if ((recv_len = recvfrom(sockfd_recv, buffer, sizeof(buffer), 0, NULL, NULL)) < 0) {
            perror("recvfrom error");
            break; // 發生錯誤時跳出迴圈
        }

        // 3. 解析封包
        eth = (struct ethhdr *)buffer;

        // 檢查是否為 ARP 封包
        if (ntohs(eth->h_proto) == ETH_P_ARP) {
            arp = (struct ether_arp *)(buffer + sizeof(struct ethhdr));
            
            // --- 執行過濾邏輯 ---
            if (!is_filtering) {
                // 模式 1: 不過濾 (-l -a)，直接印出
                print_arp_packet(arp);
            } else {
                // 模式 2: 過濾 (-l <ip>)
                // 檢查 發送方IP 或 目標IP 是否符合過濾器
                if (memcmp(arp->arp_spa, filter_ip_bytes, 4) == 0 ||
                    memcmp(arp->arp_tpa, filter_ip_bytes, 4) == 0)
                {
                    // 符合條件，印出
                    print_arp_packet(arp);
                }
            }
            // --- 過濾邏輯結束 ---
        }
    }

    close(sockfd_recv);
}


void daemon_arp_reply(const char *if_name, const char *spoof_mac_str, const char *target_ip_str) {
    int sockfd_recv;
    unsigned char recv_buffer[1500];
    unsigned char send_buffer[64];
    ssize_t recv_len;
    
    struct ethhdr *eth_recv, *eth_reply;
    struct ether_arp *arp_recv, *arp_reply;

    unsigned char target_ip_bytes[4];
    unsigned char spoof_mac_bytes[ETH_ALEN];
    
    // 1. 解析我們要 "假裝" 的 IP 和 MAC
    if (parse_ip(target_ip_str, target_ip_bytes) != 0) {
        fprintf(stderr, "Error: Invalid target IP address format '%s'.\n", target_ip_str);
        return;
    }
    if (parse_mac(spoof_mac_str, spoof_mac_bytes) != 0) {
        fprintf(stderr, "Error: Invalid spoof MAC address format '%s'.\n", spoof_mac_str);
        return;
    }

    printf("Starting ARP Daemon on %s...\n", if_name);
    printf("Listening for queries for IP: %s\n", target_ip_str);
    printf("Will reply with MAC: %s\n", spoof_mac_str);
    printf("(Press Ctrl+C to stop)\n");

    // 2. 建立 Raw Socket
    // 我們需要同時 "收" (SOCK_RAW) 和 "發" (PF_PACKET)
    // 我們可以用一個 socket 做到這兩件事
    if ((sockfd_recv = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ARP))) < 0) {
        perror("open recv socket error");
        return;
    }

    // 3. 綁定到特定介面 (非常重要!)
    if (setsockopt(sockfd_recv, SOL_SOCKET, SO_BINDTODEVICE, if_name, strlen(if_name)) < 0) {
        perror("setsockopt SO_BINDTODEVICE error");
        close(sockfd_recv);
        return;
    }

    // 4. 準備 sockaddr_ll, 供 sendto() 使用
    // (我們會在迴圈中填入 if_index 和 dest_mac)
    struct sockaddr_ll sa;
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_halen = ETH_ALEN;
    
    // 取得 if_index
    int if_index = get_if_index(sockfd_recv, if_name);
    if (if_index < 0) {
        close(sockfd_recv);
        return;
    }
    sa.sll_ifindex = if_index;

    // 5. 進入主迴圈
    while (keep_running) {
        recv_len = recvfrom(sockfd_recv, recv_buffer, sizeof(recv_buffer), 0, NULL, NULL);

        if (recv_len < 0) {
            if (errno == EINTR && keep_running == 0) {
                break; // 正常的 Ctrl+C 退出
            }
            perror("recvfrom error");
            break;
        }

        // 6. 解析收到的封包
        eth_recv = (struct ethhdr *)recv_buffer;
        arp_recv = (struct ether_arp *)(recv_buffer + sizeof(struct ethhdr));

        // 7. --- 核心邏輯 ---
        // 檢查: 1. 是 ARP
        //       2. 是 Request
        //       3. 是在問我們要的 IP
        if (ntohs(eth_recv->h_proto) == ETH_P_ARP &&
            ntohs(arp_recv->ea_hdr.ar_op) == ARPOP_REQUEST &&
            memcmp(arp_recv->arp_tpa, target_ip_bytes, 4) == 0)
        {
            printf("Got Request for %s from ", target_ip_str);
            print_ip_addr(arp_recv->arp_spa);
            printf(" / ");
            print_mac_addr(arp_recv->arp_sha);
            printf("... Sending reply.\n");

            // 8. 準備回覆封包
            eth_reply = (struct ethhdr *)send_buffer;
            arp_reply = (struct ether_arp *)(send_buffer + sizeof(struct ethhdr));
            
            // 8a. 填寫 L2 乙太標頭
            memcpy(eth_reply->h_dest, eth_recv->h_source, ETH_ALEN); // 目的 = 原始發送者
            memcpy(eth_reply->h_source, spoof_mac_bytes, ETH_ALEN); // 來源 = 我們假裝的 MAC
            eth_reply->h_proto = htons(ETH_P_ARP);
            
            // 8b. 填寫 L3 ARP 標頭 (使用 arp.h)
            set_hard_type(arp_reply, ARPHRD_ETHER);
            set_prot_type(arp_reply, ETH_P_IP);
            set_hard_size(arp_reply, ETH_ALEN);
            set_prot_size(arp_reply, 4);
            set_op_code(arp_reply, ARPOP_REPLY);

            // Sender (我們假裝的)
            set_sender_hardware_addr(arp_reply, (char *)spoof_mac_bytes);
            set_sender_protocol_addr(arp_reply, (char *)target_ip_bytes);
            // Target (原始發送者)
            set_target_hardware_addr(arp_reply, (char *)arp_recv->arp_sha);
            set_target_protocol_addr(arp_reply, (char *)arp_recv->arp_spa);

            // 9. 更新 sendto() 的 L2 目的地
            memcpy(sa.sll_addr, eth_recv->h_source, ETH_ALEN);
            
            // 10. 發送
            int packet_size = sizeof(struct ethhdr) + sizeof(struct ether_arp);
            if (sendto(sockfd_recv, send_buffer, packet_size, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
                perror("sendto error in daemon");
            }
        }
    } // 迴圈結束

    printf("ARP Daemon shutting down...\n");
    close(sockfd_recv);
}
// --- query_arp (重構) ---
void query_arp(const char *if_name, const char *ip_str) {
    int sockfd_send, sockfd_recv;
    unsigned char target_ip[4];
    unsigned char my_mac[ETH_ALEN];
    unsigned char my_ip[4];
    int if_index;

    unsigned char send_buffer[64];
    unsigned char recv_buffer[1500];
    struct ethhdr *eth_reply;
    struct ether_arp *arp_request, *arp_reply;

    unsigned char eth_broadcast_mac[ETH_ALEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    unsigned char arp_target_mac[ETH_ALEN] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    // 1. 解析目標 IP
    if (parse_ip(ip_str, target_ip) != 0) {
        fprintf(stderr, "Error: Invalid target IP address format.\n");
        return;
    }

    // 2. 建立發送 Socket (隨便一個 socket 拿來做 ioctl)
    if ((sockfd_send = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ARP))) < 0) {
        perror("open send socket error");
        return;
    }

    // 3. 取得本機資訊
    if_index = get_if_index(sockfd_send, if_name);
    if (get_my_mac(sockfd_send, if_name, my_mac) != 0 || 
        get_my_ip(sockfd_send, if_name, my_ip) != 0) {
        fprintf(stderr, "Error: Could not get local interface info.\n");
        close(sockfd_send);
        return;
    }

    printf("Querying for %s on %s [My MAC: %02x:%02x:%02x:%02x:%02x:%02x, My IP: %d.%d.%d.%d]\n",
           ip_str, if_name, my_mac[0], my_mac[1], my_mac[2], my_mac[3], my_mac[4], my_mac[5],
           my_ip[0], my_ip[1], my_ip[2], my_ip[3]);

    // 4. 建立接收 Socket (PF_PACKET 才能收到 L2 封包)
    if ((sockfd_recv = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ARP))) < 0) {
        perror("open recv socket error");
        close(sockfd_send);
        return;
    }

    // 5. <<< 關鍵: 設定 1 秒 timeout
    struct timeval tv;
    tv.tv_sec = 1;  // 1 秒
    tv.tv_usec = 0; // 0 微秒
    if (setsockopt(sockfd_recv, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        perror("setsockopt SO_RCVTIMEO error");
        close(sockfd_send);
        close(sockfd_recv);
        return;
    }
    
    // 6. 綁定接收 Socket 到指定介面
    if (setsockopt(sockfd_recv, SOL_SOCKET, SO_BINDTODEVICE, if_name, strlen(if_name)) < 0) {
        perror("setsockopt SO_BINDTODEVICE error");
        close(sockfd_send);
        close(sockfd_recv);
        return;
    }
    // 7. 準備 ARP Request 封包
    memset(send_buffer, 0, sizeof(send_buffer));
    eth_reply = (struct ethhdr *)send_buffer; 
    arp_request = (struct ether_arp *)(send_buffer + sizeof(struct ethhdr));

    // L2 Ethernet Header
    memcpy(eth_reply->h_dest, eth_broadcast_mac, ETH_ALEN);
    memcpy(eth_reply->h_source, my_mac, ETH_ALEN);
    eth_reply->h_proto = htons(ETH_P_ARP);
    
    // L3 ARP Header <<< 重構: 使用 arp.h 中的 Setter 函數 >>>
    set_hard_type(arp_request, ARPHRD_ETHER);
    set_prot_type(arp_request, ETH_P_IP);
    set_hard_size(arp_request, ETH_ALEN);
    set_prot_size(arp_request, 4);
    set_op_code(arp_request, ARPOP_REQUEST);

    set_sender_hardware_addr(arp_request, (char *)my_mac);
    set_sender_protocol_addr(arp_request, (char *)my_ip);
    
    set_target_hardware_addr(arp_request, (char *)arp_target_mac);
    set_target_protocol_addr(arp_request, (char *)target_ip);

    // 8. 準備 sendto()
    struct sockaddr_ll sa;
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_ifindex = if_index;
    sa.sll_halen = ETH_ALEN;
    memcpy(sa.sll_addr, eth_broadcast_mac, ETH_ALEN);
    
    int packet_size = sizeof(struct ethhdr) + sizeof(struct ether_arp);

    // 9. --- 主迴圈 ---
	int got_reply= 0;
    while (!got_reply) {
        printf("Sending request for %s...\n", ip_str);
        if (sendto(sockfd_send, send_buffer, packet_size, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) { /*...*/ }

        ssize_t recv_len;
        while(keep_running) {
            recv_len = recvfrom(sockfd_recv, recv_buffer, sizeof(recv_buffer), 0, NULL, NULL);

            if (recv_len < 0) {
                if (errno == EWOULDBLOCK || errno == EAGAIN) { break; } // Timeout
                perror("recvfrom error");
				got_reply = 1;
                //keep_running = 0; 
                break;
            }

            // 檢查封包 (保持不變, memcmp 更有效率)
            eth_reply = (struct ethhdr *)recv_buffer;
            if (ntohs(eth_reply->h_proto) == ETH_P_ARP) {
                arp_reply = (struct ether_arp *)(recv_buffer + sizeof(struct ethhdr));
                if (ntohs(arp_reply->ea_hdr.ar_op) == ARPOP_REPLY &&
                    memcmp(arp_reply->arp_spa, target_ip, 4) == 0)
                {
                    printf("\n=== Reply Received! ===\n");
                    print_arp_packet(arp_reply);
					got_reply = 1;
                    //keep_running = 0; 
                    break;
                }
            }
        } // 內層 recv 迴圈結束

        if (keep_running) {
            sleep(1); 
        }

    } // 外層 send 迴圈結束

    close(sockfd_send);
    close(sockfd_recv);
    printf("Query finished.\n");
}

// --- Main (保持不變) ---
int main(int argc, char *argv[]) {
    
    if (geteuid() != 0) {
        fprintf(stderr, "Error: This program must be run as root (or with sudo).\n");
        return 1;
    }
    //signal(SIGINT, handle_sigint);

    if (argc == 1) { show_help(); return 0; }
    char *flag = argv[1];

    if (argc == 2 && strcmp(flag, "-help") == 0) { show_help(); return 0; }

    if (strcmp(flag, "-l") == 0) {
        if (argc == 3 && strcmp(argv[2], "-a") == 0) { 
			capture_arp(DEVICE_NAME, NULL); 
			return 0; 
		}
        if (argc == 3) { capture_arp(DEVICE_NAME, argv[2]); return 0; }
        fprintf(stderr, "Error: Invalid arguments for -l.\n"); show_help(); return 1;
    }
    if (strcmp(flag, "-q") == 0) {
        if (argc == 3) { query_arp(DEVICE_NAME, argv[2]); return 0; }
        fprintf(stderr, "Error: -q option requires an <ip_address>.\n"); show_help(); return 1;
    }
    if (argc == 3) {
        daemon_arp_reply(DEVICE_NAME, argv[1], argv[2]) ;
        return 0;
    }
    
    fprintf(stderr, "Error: Unknown command or invalid arguments.\n");
    show_help();
    return 1;
}