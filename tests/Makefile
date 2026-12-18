# Unit tests for uIP with gcov coverage.
#   make test   -> build + run the tests (coverage data in obj/)
#   make poc    -> build + run the urgent pointer PoC with AddressSanitizer
CC      = gcc
APPS    = webserver
SRC     = ../uip/uip.c ../uip/uip_arp.c ../uip/uiplib.c ../uip/psock.c \
          ../uip/timer.c ../uip/uip-neighbor.c \
          ../apps/webserver/httpd.c ../apps/webserver/http-strings.c \
          ../apps/webserver/httpd-fs.c ../apps/webserver/httpd-cgi.c \
          ../unix/clock-arch.c test_uip.c
CFLAGS  = -g -O0 -I../uip -I../unix -I../apps/webserver -fpack-struct

all: test

test_uip: $(SRC)
	$(CC) $(CFLAGS) --coverage $(SRC) -o $@

test: test_uip
	./test_uip

poc_urgent: $(SRC)
	$(CC) $(CFLAGS) -DPOC_URGENT -fsanitize=address $(SRC) -o $@

poc: poc_urgent
	./poc_urgent

clean:
	rm -f test_uip poc_urgent *.gcda *.gcno *.gcov
