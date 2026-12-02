LDLIBS = -lsodium
RM = rm

CFLAGS += -Wall -pedantic -std=iso9899:2024 -Wextra -Werror

fourpipe: xlib.o crypto.o fourpipe.o
	$(CC) $(LDFLAGS) -o fourpipe xlib.o crypto.o fourpipe.o $(LDLIBS)

xlib.o: xlib.h xlib.c
	$(CC) $(CFLAGS) -c xlib.c -o xlib.o

crypto.o: xlib.h crypto.h crypto.c
	$(CC) $(CFLAGS) -c crypto.c -o crypto.o

fourpipe.o: xlib.h crypto.h fourpipe.c
	$(CC) $(CFLAGS) -c fourpipe.c -o fourpipe.o

test: fourpipe
	$(eval TD=$(shell mktemp -d))
	FOURPIPE_OP="create_kem_keypair" \
	FOURPIPE_PN="$(TD)/pk" FOURPIPE_SN="$(TD)/sk" ./fourpipe
	FOURPIPE_OP="propose_shared_secret" \
	FOURPIPE_PN="$(TD)/pk" ./fourpipe >"$(TD)/ct_ss"
	$(RM) -rf "$(TD)"

clean:
	$(RM) -f xlib.o crypto.o fourpipe.o fourpipe

