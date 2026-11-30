LDLIBS = -lsodium
RM = rm

CFLAGS += -Wall -pedantic -std=iso9899:2024 -Wextra -Werror

fourpipe: fourpipe.o
	$(CC) $(LDFLAGS) -o fourpipe fourpipe.o $(LDLIBS)

fourpipe.o: fourpipe.c
	$(CC) $(CFLAGS) -c fourpipe.c -o fourpipe.o

clean:
	$(RM) -f fourpipe.o fourpipe

