#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <netdb.h>
#include <unistd.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/ioctl.h> // 新增: 取得網卡資訊用
#include <net/if.h>    // 新增: 取得網卡資訊用
#include <time.h>      // 新增: 計算 RTT 用

#include "fill_packet.h"
#include "pcap.h"

pid_t pid;
char *dev = NULL;      // 介面名稱 (ex: eth0)
int expected_seq = 0;  // 目前預期的 Sequence Number

// 輔助函式: 取得本機 IP 與 Netmask
void get_local_info(const char *interface, char *ip_str, uint32_t *ip_int, uint32_t *mask_int) {
    int fd;
    struct ifreq ifr;
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    ifr.ifr_addr.sa_family = AF_INET;
    strncpy(ifr.ifr_name, interface, IFNAMSIZ-1);
    
    // Get IP
    ioctl(fd, SIOCGIFADDR, &ifr);
    strcpy(ip_str, inet_ntoa(((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr));
    *ip_int = ntohl(((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr);
    
    // Get Netmask
    ioctl(fd, SIOCGIFNETMASK, &ifr);
    *mask_int = ntohl(((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr.s_addr);
    close(fd);
}

int main(int argc, char* argv[])
{
	int sockfd;
	int on = 1;
	
	
	pid = getpid();
	struct sockaddr_in dst;
	// 注意: 這裡使用 myicmp 而非 icmphdr，確保包含 IP option 空間
	myicmp *packet = (myicmp*)malloc(PACKET_SIZE);
	int timeout = DEFAULT_TIMEOUT;
	
	// [新增] 解析參數 -i 與 -t
	int ch;
	while ((ch = getopt(argc, argv, "i:t:")) != -1) {
		switch (ch) {
			case 'i': dev = optarg; break;
			case 't': timeout = atoi(optarg); break;
		}
	}
	if (!dev) {
		fprintf(stderr, "Usage: sudo %s -i <interface> -t <timeout_ms>\n", argv[0]);
		exit(1);
	}

	// [新增] 計算子網域資訊
	char my_ip_str[INET_ADDRSTRLEN];
	uint32_t my_ip_int, my_mask_int;
	get_local_info(dev, my_ip_str, &my_ip_int, &my_mask_int);

	uint32_t network_addr = my_ip_int & my_mask_int;
	uint32_t broadcast_addr = network_addr | (~my_mask_int);
	/* 
	 * in pcap.c, initialize the pcap
	 */
	my_pcap_init( my_ip_str , timeout);

	if((sockfd = socket(AF_INET, SOCK_RAW , IPPROTO_RAW)) < 0)
	{
		perror("socket");
		exit(1);
	}

	if(setsockopt( sockfd, IPPROTO_IP, IP_HDRINCL, &on, sizeof(on)) < 0)
	{
		perror("setsockopt");
		exit(1);
	}
	
	
	
	/*
	 *   Use "sendto" to send packets, and use "pcap_get_reply"(in pcap.c) 
		 or use the standard socket like the one in the ARP homework
 	 *   to get the "ICMP echo response" packets 
	 *	 You should reset the timer every time before you send a packet.
	 
	 if(sendto(sockfd, packet, PACKET_SIZE, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0)
	{
			perror("sendto");
			exit(1);
	}
	*/
	// 初始化 Sequence
	expected_seq = 0;

	// [新增] 掃描迴圈：從 Network+1 到 Broadcast-1
	for (uint32_t curr = network_addr + 1; curr < broadcast_addr; curr++) {
		
		if (curr == my_ip_int) continue; // 跳過自己

		expected_seq++; // 更新全域變數，讓 pcap.c 知道我們要等哪個 seq
		
		// 設定目的 IP
		struct in_addr target_addr;
		target_addr.s_addr = htonl(curr);
		char *target_ip_str = inet_ntoa(target_addr);
		
		memset(&dst, 0, sizeof(dst));
		dst.sin_family = AF_INET;
		dst.sin_addr.s_addr = target_addr.s_addr;

		// 填寫封包
		memset(packet, 0, PACKET_SIZE);
		fill_iphdr(&packet->ip_hdr, my_ip_str, target_ip_str);
		memset(packet->ip_option, 0, IP_OPTION_SIZE); // 確保 Option 為 0
		fill_icmphdr(&packet->icmp_hdr, expected_seq);

		printf("PING %s (data size=%lu, id=0x%x, seq=%d, timeout=%d ms)\n", 
               target_ip_str, ICMP_DATA_SIZE, MY_CUSTOM_ID, expected_seq, timeout);

		struct timespec start, end;
		clock_gettime(CLOCK_MONOTONIC, &start);

		/*
		 * Use "sendto" to send packets...
		 * (保留原本結構，但在迴圈內執行)
		 */
		if(sendto(sockfd, packet, PACKET_SIZE, 0, (struct sockaddr *)&dst, sizeof(dst)) < 0)
		{
			perror("sendto");
			continue; // 失敗則跳下一個
		}

		/*
		 * ...and use "pcap_get_reply"(in pcap.c)
		 * (使用無參數版本，內部讀取 extern expected_seq)
		 */
		if (pcap_get_reply()) {
			clock_gettime(CLOCK_MONOTONIC, &end);
			double rtt = (end.tv_sec - start.tv_sec) * 1000.0 + (end.tv_nsec - start.tv_nsec) / 1000000.0;
			printf("Reply from %s, time %.5f ms\n", target_ip_str, rtt);
		} else {
			printf("Destination unreachable\n");
		}
	}

	free(packet);
	close(sockfd); // 補上 close
	return 0;
}

