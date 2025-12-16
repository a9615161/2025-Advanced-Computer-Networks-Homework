# 2025 Advanced Computer Networks Homework 彙整

本文件彙整三個網路程式作業（ARP, ERS, ICMP Scanner）的詳細資訊，包含作業要求、編譯方式以及實作中的關鍵 C 語言語法。

---

## 1. Homework 3: ARP Sniffer & Spoofing

### 作業要求

本作業的目標是學習如何建立、發送與接收 Ethernet Frames，並理解 ARP 協定的運作。程式需具備以下功能：

1. **ARP Sniffer (`-l`)**
   - 監聽並顯示所有 ARP 封包 (`-l -a`)
   - 過濾特定 IP 的 ARP 封包 (`-l <ip>`)

2. **ARP Query (`-q`)**
   - 發送 ARP Request 廣播封包，查詢特定 IP 的 MAC 位址

3. **ARP Spoofing / Daemon**
   - 作為 Daemon，當收到對特定 `<target_ip>` 的 ARP Request 時，回覆偽造的 MAC 位址 `<fake_mac>`

---

### Build 方式 (Makefile)

對應資料夾：`arp/`

~~~makefile
all:
	gcc -o arp arp.c main.c

clean:
	rm -f arp
~~~

- **編譯指令**：`make`
- **執行檔名稱**：`arp`

---

### 關鍵語法（C Implementation）

#### 1. 建立 Raw Socket（L2 層級）

~~~c
int sockfd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
~~~

#### 2. 取得網路介面資訊（ioctl）

~~~c
struct ifreq req;
strncpy(req.ifr_name, "eth0", IFNAMSIZ);

ioctl(sock, SIOCGIFINDEX, &req);
int if_index = req.ifr_ifindex;

ioctl(sock, SIOCGIFHWADDR, &req);
unsigned char *my_mac =
	(unsigned char *)req.ifr_hwaddr.sa_data;
~~~

#### 3. ARP 封包結構

~~~c
struct ethhdr *eth = (struct ethhdr *)buffer;
struct ether_arp *arp =
	(struct ether_arp *)(buffer + sizeof(struct ethhdr));

arp->ea_hdr.ar_op = htons(ARPOP_REQUEST);
~~~

#### 4. 發送封包

~~~c
struct sockaddr_ll sa;
sa.sll_family  = AF_PACKET;
sa.sll_ifindex = if_index;
sa.sll_halen   = ETH_ALEN;

sendto(sockfd, buffer, packet_size, 0,
       (struct sockaddr *)&sa, sizeof(sa));
~~~

---

## 2. Homework 4: ERS (Expanding Ring Search)

### 作業要求

- 使用 ICMP Echo Request
- 透過調整 IP Header 的 TTL
- 觸發 `ICMP Time Exceeded` 以探測路由器

使用方式：
~~~
./prog <hop-distance> <destination>
~~~


---

### Build 方式 (Makefile)

對應資料夾：`ERS/`

~~~makefile
CC = gcc
CFLAGS = -Wall -g

all: prog

prog: main.o fill_packet.o
	$(CC) $(CFLAGS) -o prog main.o fill_packet.o

clean:
	rm -f *.o prog
~~~

---

### 關鍵語法

#### Raw Socket + IP_HDRINCL

~~~c
int sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);

int on = 1;
setsockopt(sockfd, IPPROTO_IP,
           IP_HDRINCL, &on, sizeof(on));
~~~

#### 設定 TTL

~~~c
ip_hdr->ip_ttl = ttl;
ip_hdr->ip_p   = IPPROTO_ICMP;
~~~

#### poll Timeout

~~~c
struct pollfd pfd;
pfd.fd = sockfd;
pfd.events = POLLIN;

poll(&pfd, 1, 2000);
~~~

---

## 3. Homework 5: Subnet IP Scanner

### 作業要求

- 自動偵測介面 IP / Netmask
- 掃描子網域內所有 IP
- TTL = 1
- 使用 libpcap 接收 Echo Reply

---

### Build 方式 (Makefile)

對應資料夾：`ICMP_scanner/`

~~~makefile
all:
	gcc main.c fill_packet.c pcap.c \
	    -o ipscanner -lpcap

clean:
	rm ipscanner
~~~

---

### libpcap 接收

~~~c
pcap_t *p = pcap_open_live(
	dev, 8000, 1, timeout, errbuf);

pcap_setnonblock(p, 1, errbuf);
~~~

---

## 注意事項

1. 執行需使用 `sudo`
2. 作業環境：Ubuntu 24.04
3. 嚴禁抄襲，需自行撰寫
