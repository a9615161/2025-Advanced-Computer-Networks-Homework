CC = gcc
CFLAGS = -Wall -g

all: prog

prog: main.o fill_packet.o
	$(CC) $(CFLAGS) -o prog main.o fill_packet.o

main.o: main.c fill_packet.h
	$(CC) $(CFLAGS) -c main.c

fill_packet.o: fill_packet.c fill_packet.h
	$(CC) $(CFLAGS) -c fill_packet.c

test:prog
	sudo ./prog 3 8.8.8.8
clean:
	rm -f *.o prog