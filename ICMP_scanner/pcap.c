#include "pcap.h"
#include <sys/types.h>
#include <pcap/pcap.h>
#include <netinet/in.h>
#include <string.h>
#include<time.h>
#include<unistd.h>
// 引用 main.c 定義的全域變數
extern char *dev;       // 介面名稱
extern int expected_seq; // 預期序號

static char* net;
static char* mask;

static char filter_string[FILTER_STRING_SIZE] = "";

static pcap_t *p;
static struct pcap_pkthdr hdr;

static int pcap_timeout_ms = 0; // 新增: 儲存 timeout 時間
/*
 * This function is almost completed.
 * But you still need to edit the filter string.
 */
void my_pcap_init( const char* dst_ip ,int timeout )
{	
	int ret;
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_timeout_ms = timeout;
	bpf_u_int32 netp;
	bpf_u_int32 maskp;
	
	struct in_addr addr;
	
	struct bpf_program fcode;
	
	ret = pcap_lookupnet(dev, &netp, &maskp, errbuf);
	if(ret == -1){
		fprintf(stderr,"%s\n",errbuf);
		exit(1);
	}
	
	addr.s_addr = netp;
	net = inet_ntoa(addr);	
	if(net == NULL){
		perror("inet_ntoa");
		exit(1);
	}
	
	addr.s_addr = maskp;
	mask = inet_ntoa(addr);
	if(mask == NULL){
		perror("inet_ntoa");
		exit(1);
	}
	
	
	p = pcap_open_live(dev, 8000, 1, timeout, errbuf);
	if(!p){
		fprintf(stderr,"%s\n",errbuf);
		exit(1);
	}
	
	/*
	 *    you should complete your filter string before pcap_compile
	 */
	//only keep the ICMP packets
	snprintf(filter_string, FILTER_STRING_SIZE, "icmp[icmptype] == 0 and dst host %s", dst_ip);

	if(pcap_compile(p, &fcode, filter_string, 0, maskp) == -1){
		pcap_perror(p,"pcap_compile");
		exit(1);
	}
	
	if(pcap_setfilter(p, &fcode) == -1){
		pcap_perror(p,"pcap_setfilter");
		exit(1);
	}
}


int pcap_get_reply( void )
{
	const u_char *ptr;
    struct ip *ip_header;
    struct icmphdr *icmp_header;
    char errbuf[PCAP_ERRBUF_SIZE];

    // [關鍵修正] 在這裡設定 Non-blocking 模式
    // 即使重複呼叫也沒關係，這樣就不用改 init 了
    if (pcap_setnonblock(p, 1, errbuf) == -1) {
        // 如果設定失敗，印出警告但嘗試繼續
        fprintf(stderr, "Warning: pcap_setnonblock failed: %s\n", errbuf);
    }

    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);

    // 手動計時迴圈
    while (1) {
        // 1. 檢查是否超時 (使用 main.c 傳過來的 sys_timeout)
        clock_gettime(CLOCK_MONOTONIC, &now);
        double elapsed = (now.tv_sec - start.tv_sec) * 1000.0 + (now.tv_nsec - start.tv_nsec) / 1000000.0;
        
        if (elapsed > pcap_timeout_ms) {
            return 0; // Timeout
        }

        // 2. 抓取封包
        ptr = pcap_next(p, &hdr);
        
        if (ptr == NULL) {
            usleep(100); // 沒封包時稍微休息，避免 CPU 飆高
            continue;
        }

        // 3. 解析封包
        ip_header = (struct ip *)(ptr + 14); 
        int ip_header_len = ip_header->ip_hl * 4;
        icmp_header = (struct icmphdr *)((u_char*)ip_header + ip_header_len);

        // 4. 驗證 ID 和 Sequence
        if (icmp_header->type == ICMP_ECHOREPLY &&
            ntohs(icmp_header->un.echo.id) == MY_CUSTOM_ID &&
            ntohs(icmp_header->un.echo.sequence) == expected_seq) {
            
            return 1; // 成功
        }
    }
}