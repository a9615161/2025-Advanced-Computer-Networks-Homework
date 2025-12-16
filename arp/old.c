#include <netinet/if_ether.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include "arp.h"
#include <arpa/inet.h>

#include<unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include<signal.h>
#include <errno.h>

/* 
 * Change "enp2s0f5" to your device name (e.g. "eth0"), when you test your hoework.
 * If you don't know your device name, you can use "ifconfig" command on Linux.
 * You have to use "enp2s0f5" when you ready to upload your homework.
 */
#define DEVICE_NAME "eth0"

volatile sig_atomic_t keep_running = 1;

// --- Signal Handler ---
// <<< 新增: 處理 SIGINT (Ctrl+C) 的函數

static int parse_ip(const char *ip_str, unsigned char *ip_bytes) {
    // inet_pton 成功回傳 1
    if (inet_pton(AF_INET, ip_str, ip_bytes) == 1) {
        return 0;
    }
    return -1;
}









int send_arp_reply(const char *if_name, const char *mac_str, const char *ip_str) {
    int sockfd_send = 0;
    struct sockaddr_ll sa;
    struct ifreq req;
    
    unsigned char send_buffer[64]; // ARP 封包很小
    struct ethhdr *eth_reply;
    struct ether_arp *arp_reply;

    unsigned char sender_mac[ETH_ALEN];
    unsigned char sender_ip[4];
    unsigned char eth_broadcast_mac[ETH_ALEN] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    unsigned char arp_target_mac[ETH_ALEN] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    // 1. 解析傳入的 MAC 和 IP
    if (parse_mac(mac_str, sender_mac) != 0) {
        fprintf(stderr, "Error: Invalid MAC address format.\n");
        return -1;
    }
    if (parse_ip(ip_str, sender_ip) != 0) {
        fprintf(stderr, "Error: Invalid IP address format.\n");
        return -1;
    }

    // 2. 開啟 send socket
    if ((sockfd_send = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0) {
        perror("open send socket error");
        return -1;
    }

    // 3. 取得網路介面 index
    strncpy(req.ifr_name, if_name, IFNAMSIZ - 1);
    if (ioctl(sockfd_send, SIOCGIFINDEX, &req) < 0) {
        perror("ioctl SIOCGIFINDEX error");
        close(sockfd_send);
        return -1;
    }
    int if_index = req.ifr_ifindex;
    printf("Interface index: %d\n", if_index);

    // 4. 填寫 sockaddr_ll (sa)
    //    這會告訴 sendto() 要從哪個介面、以哪個 L2 目的 MAC 發送
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_ifindex = if_index; // 使用我們找到的介面
    sa.sll_halen = ETH_ALEN;   // MAC 地址長度
    // G-ARP 的 L2 目的 MAC 必須是廣播
    memcpy(sa.sll_addr, eth_broadcast_mac, ETH_ALEN);

    // 5. 建立封包
    memset(send_buffer, 0, sizeof(send_buffer));
    eth_reply = (struct ethhdr *)send_buffer;
    arp_reply = (struct ether_arp *)(send_buffer + sizeof(struct ethhdr));

    // 5a. 填寫 Ethernet Header
    memcpy(eth_reply->h_dest, eth_broadcast_mac, ETH_ALEN); // L2 目的: 廣播
    memcpy(eth_reply->h_source, sender_mac, ETH_ALEN);      // L2 來源: 我們要宣告的 MAC
    eth_reply->h_proto = htons(ETH_P_ARP);                  // 協定: ARP

    // 5b. 填寫 ARP Header (G-ARP Reply)
    arp_reply->ea_hdr.ar_hrd = htons(ARPHRD_ETHER); // 硬體: Ethernet
    arp_reply->ea_hdr.ar_pro = htons(ETH_P_IP);     // 協定: IP
    arp_reply->ea_hdr.ar_hln = ETH_ALEN;            // 硬體地址長度
    arp_reply->ea_hdr.ar_pln = 4;                   // 協定地址長度
    arp_reply->ea_hdr.ar_op = htons(ARPOP_REPLY);   // Opcode: Reply

    // Sender (SHA, SPA): 我們要宣告的 MAC 和 IP
    memcpy(arp_reply->arp_sha, sender_mac, ETH_ALEN);
    memcpy(arp_reply->arp_spa, sender_ip, 4);

    // Target (THA, TPA):
    // G-ARP Reply 通常將 Target MAC 設為 00:00:00... 或 ff:ff:ff...
    // 且將 Target IP 設為 Sender IP (宣告的 IP)
    memcpy(arp_reply->arp_tha, arp_target_mac, ETH_ALEN); 
    memcpy(arp_reply->arp_tpa, sender_ip, 4);

    // 6. 發送封包
    int packet_size = sizeof(struct ethhdr) + sizeof(struct ether_arp);
    if (sendto(sockfd_send, send_buffer, packet_size, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("sendto error");
        close(sockfd_send);
        return -1;
    }

    printf("Sent G-ARP Reply for %s -> %s\n", ip_str, mac_str);
    close(sockfd_send);
    return 0;
}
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
    eth_reply = (struct ethhdr *)send_buffer; // (名稱不改，重複使用)
    arp_request = (struct ether_arp *)(send_buffer + sizeof(struct ethhdr));

    // L2 Ethernet Header
    memcpy(eth_reply->h_dest, eth_broadcast_mac, ETH_ALEN);
    memcpy(eth_reply->h_source, my_mac, ETH_ALEN);
    eth_reply->h_proto = htons(ETH_P_ARP);
    // L3 ARP Header
    arp_request->ea_hdr.ar_hrd = htons(ARPHRD_ETHER);
    arp_request->ea_hdr.ar_pro = htons(ETH_P_IP);
    arp_request->ea_hdr.ar_hln = ETH_ALEN;
    arp_request->ea_hdr.ar_pln = 4;
    arp_request->ea_hdr.ar_op = htons(ARPOP_REQUEST);
    // Sender (我)
    memcpy(arp_request->arp_sha, my_mac, ETH_ALEN);
    memcpy(arp_request->arp_spa, my_ip, 4);
    // Target (你)
    memcpy(arp_request->arp_tha, arp_target_mac, ETH_ALEN);
    memcpy(arp_request->arp_tpa, target_ip, 4);

    // 8. 準備 sendto() 需要的 sockaddr_ll
    struct sockaddr_ll sa;
    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_ifindex = if_index;
    sa.sll_halen = ETH_ALEN;
    memcpy(sa.sll_addr, eth_broadcast_mac, ETH_ALEN);
    
    int packet_size = sizeof(struct ethhdr) + sizeof(struct ether_arp);

    // 9. --- 主迴圈 (每秒發送一次, 直到成功) ---
    while (keep_running) {
        printf("Sending request for %s...\n", ip_str);
        // (1) 發送 Request
        if (sendto(sockfd_send, send_buffer, packet_size, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
            perror("sendto error");
            break; // 發送失敗，跳出
        }

        // (2) 接收 Reply (會被 SO_RCVTIMEO 限制在 1 秒內)
        ssize_t recv_len;
        while(keep_running) {
            recv_len = recvfrom(sockfd_recv, recv_buffer, sizeof(recv_buffer), 0, NULL, NULL);

            if (recv_len < 0) {
                // 檢查是否為 Timeout
                if (errno == EWOULDBLOCK || errno == EAGAIN) {
                    // 這是預期的 Timeout
                    break; // 跳出內層迴圈 (接收迴圈)，準備下一次發送
                }
                // 其他錯誤
                perror("recvfrom error");
                keep_running = 0; // 發生嚴重錯誤，結束程式
                break;
            }

            // (3) 收到封包，解析
            eth_reply = (struct ethhdr *)recv_buffer;
            if (ntohs(eth_reply->h_proto) == ETH_P_ARP) {
                arp_reply = (struct ether_arp *)(recv_buffer + sizeof(struct ethhdr));

                // 檢查: 1. 是 Reply 2. 是我們要的 IP 回的
                if (ntohs(arp_reply->ea_hdr.ar_op) == ARPOP_REPLY &&
                    memcmp(arp_reply->arp_spa, target_ip, 4) == 0)
                {
                    // 找到了！
                    printf("\n=== Reply Received! ===\n");
                    print_arp_packet(arp_reply);
                    keep_running = 0; // 成功，結束程式
                    break;
                }
            }
        } // 內層 recv 迴圈結束

        // 如果程式還在 running (表示是 timeout, 不是 Ctrl+C 或成功)
        if (keep_running) {
            sleep(1); // 等待 1 秒再重試
        }

    } // 外層 send 迴圈結束

    close(sockfd_send);
    close(sockfd_recv);
    printf("Query finished.\n");
}
int main(int argc, char *argv[]) {
    
    // 1. 權限檢查
    if (geteuid() != 0) {
        fprintf(stderr, "Error: This program must be run as root (or with sudo).\n");
        return 1;
    }

    signal(SIGINT, handle_sigint);

    if (argc == 1) {
        show_help();
        return 0;
    }

    // --- 檢查旗標 (flag-based) ---
    char *flag = argv[1];

    // 格式: ./arp -help
    if (argc == 2 && strcmp(flag, "-help") == 0) {
        show_help();
    }
    else if (strcmp(flag, "-l") == 0) {
        if (argc == 3 && strcmp(argv[2], "-a") == 0) {
            // 格式: ./arp -l -a
            capture_arp(DEVICE_NAME, NULL); // NULL 表示不過濾
            return 0;
        }
        if (argc == 3) {
            // 格式: ./arp -l <ip>
            capture_arp(DEVICE_NAME, argv[2]); // 傳入 IP
            return 0;
        }
        // 錯誤 (例如: 只有 ./arp -l 或 ./arp -l -a <extra>)
        fprintf(stderr, "Error: Invalid arguments for -l.\n");
        show_help();
        return 1;
    }
    else if (strcmp(flag, "-q") == 0) {
        if (argc == 3) {
            // 格式: ./arp -q <ip>
            query_arp(DEVICE_NAME, argv[2]); // 傳入 IP
            return 0;
        }
        // 錯誤 (例如: 只有 ./arp -q)
        fprintf(stderr, "Error: -q option requires an <ip_address>.\n");
        show_help();
        return 1;
    }
    else if (argc == 3) {
        // 依照新格式: argv[1] 是 IP, argv[2] 是 MAC
        char *ip_str = argv[1];
        char *mac_str = argv[2];
        
        // 呼叫我們的模組
        // (注意：模組函數的簽名是 (if_name, mac, ip)，所以要傳遞正確)
        if (send_arp_reply(DEVICE_NAME, mac_str, ip_str) != 0) {
            fprintf(stderr, "Failed to send ARP packet.\n");
            return 1;
        }
    }

    // --- 所有其他情況 ---
    // (例如: ./arp -foo, 或 ./arp arg1 arg2 arg3 arg4)
    fprintf(stderr, "Error: Unknown command or invalid arguments.\n");
    show_help();
    return 1;
}
int notmain(void)
{

	int sockfd_recv = 0, sockfd_send = 0;
	struct sockaddr_ll sa;
	struct ifreq req;
	
	// Open a recv socket in data-link layer.
	if((sockfd_recv = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0)
	{
		perror("yo!open recv socket error");
		exit(1);
	}
	printf("opened socket to hear ETH broadcast, finding ARP request\n");
	unsigned char buffer[1500];       // Buffer for received packet
	unsigned char send_buffer[64];    // Buffer for sending reply (ARP is small)
	int recv_len = 0;
	/*
	 * Use recvfrom function to get packet.
	 * recvfrom( ... )
	 */
	struct ethhdr *eth_recv, *eth_reply;     // Pointers to Ethernet headers
	struct ether_arp *arp_recv, *arp_reply; // Pointers to ARP headers



	// Open a send socket in data-link layer.
	if((sockfd_send = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL))) < 0)
	{
		perror("open send socket error");
		exit(sockfd_send);
	}
	/*
	 * Use ioctl function binds the send socket and the Network Interface Card.
`	 * ioctl( ... )
	 */
	// Set the interface name in the ifreq structure
	unsigned char my_mac[ETH_ALEN];   // To store our own MAC address
	int if_index;                     // To store our interface index
	strncpy(req.ifr_name, DEVICE_NAME, IFNAMSIZ - 1);

	// Get the interface index (e.g., 2 for eth0)
	if(ioctl(sockfd_send, SIOCGIFINDEX, &req) < 0)
	{
		perror("ioctl SIOCGIFINDEX error");
		exit(1);
	}
	if_index = req.ifr_ifindex; // Save the index
	printf("Interface index: %d\n", if_index);

	// Get the interface's hardware (MAC) address
	if(ioctl(sockfd_send, SIOCGIFHWADDR, &req) < 0)
	{
		perror("ioctl SIOCGIFHWADDR error");
		exit(1);
	}
	
	memcpy(my_mac, req.ifr_hwaddr.sa_data, ETH_ALEN);
	printf("My MAC , write to req.ifr_hwaddr.sa_data: %02x:%02x:%02x:%02x:%02x:%02x\n",
		my_mac[0], my_mac[1], my_mac[2], my_mac[3], my_mac[4], my_mac[5]);
	
	// Fill the parameters of the sa.(sockaddr_ll).
	// This tells sendto() which interface to use and the L2 destination.
	memset(&sa, 0, sizeof(sa));
	sa.sll_family = AF_PACKET;
	sa.sll_protocol = htons(ETH_P_ARP);
	sa.sll_ifindex = if_index; // Use the interface index we found
	sa.sll_hatype = ARPHRD_ETHER;
	sa.sll_pkttype = PACKET_HOST; // Sending a unicast reply
	sa.sll_halen = ETH_ALEN;      // MAC address length

	// Set destination MAC address (the sender of the ARP request)
	memcpy(sa.sll_addr, eth_recv->h_source, ETH_ALEN);

	
	/*
	 * use sendto function with sa variable to send your packet out
	 * sendto( ... )
	 */
	

	// 1. Point our pointers to the send buffer
	eth_reply = (struct ethhdr *)send_buffer;
	arp_reply = (struct ether_arp *)(send_buffer + sizeof(struct ethhdr));

	// 2. Fill in the Ethernet Header for the reply
	memcpy(eth_reply->h_dest, eth_recv->h_source, ETH_ALEN); // Dest MAC = Original sender's MAC
	memcpy(eth_reply->h_source, my_mac, ETH_ALEN);           // Source MAC = My MAC
	eth_reply->h_proto = htons(ETH_P_ARP);                   // EtherType = ARP

	// 3. Fill in the ARP Header for the reply
	arp_reply->ea_hdr.ar_hrd = htons(ARPHRD_ETHER); // Hardware type: Ethernet
	arp_reply->ea_hdr.ar_pro = htons(ETH_P_IP);     // Protocol type: IP
	arp_reply->ea_hdr.ar_hln = ETH_ALEN;            // Hardware size: 6
	arp_reply->ea_hdr.ar_pln = 4;                   // Protocol size: 4
	arp_reply->ea_hdr.ar_op = htons(ARPOP_REPLY);   // Operation: Reply

	// Sender Hardware Address (SHA): My MAC
	memcpy(arp_reply->arp_sha, my_mac, ETH_ALEN);
	// Sender Protocol Address (SPA): The IP they were asking for
	memcpy(arp_reply->arp_spa, arp_recv->arp_tpa, 4);
	// Target Hardware Address (THA): The original sender's MAC
	memcpy(arp_reply->arp_tha, arp_recv->arp_sha, ETH_ALEN);
	// Target Protocol Address (TPA): The original sender's IP
	memcpy(arp_reply->arp_tpa, arp_recv->arp_spa, 4);

	// 4. Send the packet
	int packet_size = sizeof(struct ethhdr) + sizeof(struct ether_arp);
	if(sendto(sockfd_send, send_buffer, packet_size, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
	{
		perror("sendto error");
		exit(1);
	}

	printf("Sent ARP Reply!\n");
	
	close(sockfd_send);
	return 0;
}

