#include "fill_packet.h"
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/types.h>
#include <string.h>
#include <stdio.h>

void 
fill_iphdr (struct ip *ip_hdr, const char* src_ip, const char* dst_ip, int ttl)
{
    ip_hdr->ip_v = 4;
    ip_hdr->ip_hl = 7;  // 5 (header) + 2 (option 8 bytes / 4)
    ip_hdr->ip_tos = 0;
    ip_hdr->ip_len = htons(PACKET_SIZE); 
    ip_hdr->ip_id = 0; 
    ip_hdr->ip_off = htons(IP_DF); 
    ip_hdr->ip_ttl = ttl; // 使用傳入的 TTL
    ip_hdr->ip_p = IPPROTO_ICMP;
    ip_hdr->ip_sum = 0;
    
    inet_pton(AF_INET, src_ip, &(ip_hdr->ip_src));
    inet_pton(AF_INET, dst_ip, &(ip_hdr->ip_dst));
}

void
fill_icmphdr (struct icmphdr *icmp_hdr, int seq)
{
    icmp_hdr->type = ICMP_ECHO;
    icmp_hdr->code = 0;
    icmp_hdr->checksum = 0;
    icmp_hdr->un.echo.id = htons(MY_CUSTOM_ID);
    icmp_hdr->un.echo.sequence = htons(seq);
    
    u8 *data_ptr = (u8 *)icmp_hdr + sizeof(struct icmphdr);
    memset(data_ptr, 0, ICMP_DATA_SIZE);
    strncpy((char *)data_ptr, MY_STUDENT_ID, ICMP_DATA_SIZE - 1);
    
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