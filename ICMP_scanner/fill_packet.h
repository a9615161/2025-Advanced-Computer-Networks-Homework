#ifndef __FILLPACKET__H_
#define __FILLPACKET__H_

#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <sys/types.h>

typedef char u8;
typedef unsigned short u16;

#define PACKET_SIZE         92
#define IP_OPTION_SIZE      8

/* * 計算 ICMP 封包大小 (不含 IP header 與 IP Option)
 * 92 - 20 - 8 = 64 bytes 
 */
#define ICMP_PACKET_SIZE    (PACKET_SIZE - (int)sizeof(struct ip) - IP_OPTION_SIZE)

/* * 計算 ICMP Data 大小 (不含 ICMP header)
 * 64 - 8 = 56 bytes 
 */
#define ICMP_DATA_SIZE      (ICMP_PACKET_SIZE - (int)sizeof(struct icmphdr))

#define DEFAULT_SEND_COUNT  4
#define DEFAULT_TIMEOUT     1500

#define MY_CUSTOM_ID        48763
// TODO: 請填入你的學號
#define MY_STUDENT_ID       "M143140013" 

typedef struct
{
    /* * [Offset: 0 ~ 19 bytes] (Total 20 bytes)
     * 標準 IP Header
     */
    struct ip ip_hdr;

    /* * [Offset: 20 ~ 27 bytes] (Total 8 bytes)
     * IP Options 欄位
     * 注意：因為保留此欄位，fill_packet.c 中的 ip_hl 必須設為 7 (28 bytes)
     */
    u8 ip_option[8];

    /* * [Offset: 28 ~ 35 bytes] (Total 8 bytes)
     * ICMP Header 
     * 內部變數詳細 Offset 如下：
     * - type:     Offset 28 (1 byte)
     * - code:     Offset 29 (1 byte)
     * - checksum: Offset 30 (2 bytes)
     * - id:       Offset 32 (2 bytes)  <-- 也就是 un.echo.id
     * - sequence: Offset 34 (2 bytes)  <-- 也就是 un.echo.sequence
     */
    struct icmphdr icmp_hdr;

    /* * [Offset: 36 ~ 91 bytes] (Total 56 bytes)
     * Data Payload (存放學號)
     */
    u8 data[ICMP_DATA_SIZE];

} myicmp;

void fill_iphdr (struct ip *ip_hdr, const char* src_ip, const char* dst_ip);
void fill_icmphdr (struct icmphdr *icmp_hdr, int seq);
u16 fill_cksum (u16 *addr, int len);
 
#endif