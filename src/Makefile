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
	FOURPIPE_PN="$(TD)/pk" ./fourpipe >"$(TD)/ss_ct"
	cut -d'_' -f1 "$(TD)/ss_ct" | tr -d '\n' >"$(TD)/ss1"
	cut -d'_' -f2 "$(TD)/ss_ct" | tr -d '\n' >"$(TD)/ct"
	cat "$(TD)/ct" | FOURPIPE_OP="extract_shared_secret" \
	FOURPIPE_SN="$(TD)/sk" ./fourpipe >"$(TD)/ss2"
	cmp -s "$(TD)/ss1" "$(TD)/ss2"
	$(RM) -rf "$(TD)"

clean:
	$(RM) -f xlib.o crypto.o fourpipe.o fourpipe

