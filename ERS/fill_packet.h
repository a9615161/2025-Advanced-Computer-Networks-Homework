#ifndef __FILLPACKET__H_
#define __FILLPACKET__H_

#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/types.h>

typedef char u8;
typedef unsigned short u16;

#define PACKET_SIZE         92
#define IP_OPTION_SIZE      8
#define ICMP_PACKET_SIZE    (PACKET_SIZE - (int)sizeof(struct ip) - IP_OPTION_SIZE)
#define ICMP_DATA_SIZE      (ICMP_PACKET_SIZE - (int)sizeof(struct icmphdr))

#define MY_CUSTOM_ID        9999
#define MY_STUDENT_ID       "ERS_DEMO" 

typedef struct
{
    struct ip ip_hdr;
    u8 ip_option[8];
    struct icmphdr icmp_hdr;
    u8 data[ICMP_DATA_SIZE];
} myicmp;

// 修改: 增加 ttl 參數
void fill_iphdr (struct ip *ip_hdr, const char* src_ip, const char* dst_ip, int ttl);
void fill_icmphdr (struct icmphdr *icmp_hdr, int seq);
u16 fill_cksum (u16 *addr, int len);
 
#endif