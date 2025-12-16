#include "fill_packet.h"
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/types.h>
#include <string.h>
#include <stdio.h>



/*
Fill the IP header according to the following format:
1. Header length = calculate by youself
2. Total length = calculate by youself
3. Id = 0
4. Flag = don’t fragment
5. TTL = 1
6. Protocol = ICMP
7. Checksum (You can let OS do it.)
*/ 
void 
fill_iphdr (struct ip *ip_hdr, const char* src_ip, const char* dst_ip)
{
    ip_hdr->ip_v = 4;   //ipv4
    ip_hdr->ip_hl = 7;  //包含 Option, 28 bytes
    ip_hdr->ip_tos = 0; //Type of Service (TOS)
    ip_hdr->ip_len = htons(PACKET_SIZE); 
    ip_hdr->ip_id = 0; 
    ip_hdr->ip_off = htons(IP_DF); //don’t fragment
    ip_hdr->ip_ttl = 1; 
    ip_hdr->ip_p = IPPROTO_ICMP;//Protocol = ICMP
    ip_hdr->ip_sum = 0; // (You can let OS do it.)
    
    inet_pton(AF_INET, src_ip, &(ip_hdr->ip_src));
    inet_pton(AF_INET, dst_ip, &(ip_hdr->ip_dst));
}

void
fill_icmphdr (struct icmphdr *icmp_hdr, int seq)
{
    // Type: 8 (Echo Request)
    icmp_hdr->type = ICMP_ECHO;
    //Code: 0
    icmp_hdr->code = 0;
    //Checksum: 計算前先清零
    icmp_hdr->checksum = 0;
    
    //  48763
    icmp_hdr->un.echo.id = htons(MY_CUSTOM_ID);
    // Sequence Number: 遞增序列
    icmp_hdr->un.echo.sequence = htons(seq);
    // 取得資料區段的ptr
    u8 *data_ptr = (u8 *)icmp_hdr + sizeof(struct icmphdr);
    // 填寫學號
    memset(data_ptr, 0, ICMP_DATA_SIZE);
    strncpy((char *)data_ptr, MY_STUDENT_ID, ICMP_DATA_SIZE - 1);
    //計算 ICMP Checksum
    icmp_hdr->checksum = fill_cksum((u16*)icmp_hdr, ICMP_PACKET_SIZE);
}

u16
fill_cksum(u16 *addr, int len)
{
    int nleft = len;
    int sum = 0;
    u16 *w = addr;
    u16 answer = 0;

    while (nleft > 1) {
        sum += *w++;
        nleft -= 2;
    }

    if (nleft == 1) {
        *(unsigned char *)(&answer) = *(unsigned char *)w;
        sum += answer;
    }

    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    answer = ~sum;
    
    return (answer);
}

//check in_cksum ing ping.c for checksum impl
