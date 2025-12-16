all: 
	gcc main.c fill_packet.c pcap.c -o ipscanner -lpcap
test:ipscanner
	sudo ./ipscanner -i eth0 -t 1000
clean:ipscanner
	rm ipscanner