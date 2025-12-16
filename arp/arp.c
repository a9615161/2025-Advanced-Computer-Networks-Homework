#include "./arp.h"

#include <netinet/if_ether.h>
#include <net/ethernet.h>
#include <linux/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h> // <<< 為了 htons()

//You can fill the following functions or add other functions if needed. If not, you needn't write anything in them.  
void set_hard_type(struct ether_arp *packet, unsigned short int type)
{
    // <<< 修正: 存取 ea_hdr.ar_hrd 而不是 arp_hrd
    packet->ea_hdr.ar_hrd = htons(type);
}
void set_prot_type(struct ether_arp *packet, unsigned short int type)
{
    // <<< 修正: 存取 ea_hdr.ar_pro
    packet->ea_hdr.ar_pro = htons(type);
}
void set_hard_size(struct ether_arp *packet, unsigned char size)
{
    // <<< 修正: 存取 ea_hdr.ar_hln
    packet->ea_hdr.ar_hln = size;
}
void set_prot_size(struct ether_arp *packet, unsigned char size)
{
    // <<< 修正: 存取 ea_hdr.ar_pln
    packet->ea_hdr.ar_pln = size;
}
void set_op_code(struct ether_arp *packet, short int code)
{
    // <<< 修正: 存取 ea_hdr.ar_op
    packet->ea_hdr.ar_op = htons(code);
}

void set_sender_hardware_addr(struct ether_arp *packet, char *address)
{
    memcpy(packet->arp_sha,address,ETH_ALEN);
}
void set_sender_protocol_addr(struct ether_arp *packet, char *address)
{
    memcpy(packet->arp_spa, address, 4);
}
void set_target_hardware_addr(struct ether_arp *packet, char *address)
{
    memcpy(packet->arp_tha, address, ETH_ALEN);
}
void set_target_protocol_addr(struct ether_arp *packet, char *address)
{
    memcpy(packet->arp_tpa, address, 4);
}

char* get_target_protocol_addr(struct ether_arp *packet)
{
    char *addr = malloc(4);
    if (!addr) return NULL;
    memcpy(addr, packet->arp_tpa,4);
    return addr;
}
char* get_sender_protocol_addr(struct ether_arp *packet)
{
    char *addr = malloc(4);
    if (!addr) return NULL;
    memcpy(addr, packet->arp_spa,4);
    return addr;
}
char* get_sender_hardware_addr(struct ether_arp *packet)
{
    char *addr = malloc(ETH_ALEN);
    if (!addr) return NULL;
    memcpy(addr, packet->arp_sha, ETH_ALEN);
    return addr;
}
char* get_target_hardware_addr(struct ether_arp *packet)
{
    char *addr = malloc(ETH_ALEN);
    if (!addr) return NULL;
    memcpy(addr, packet->arp_tha, ETH_ALEN);
    return addr;
}