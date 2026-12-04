UNAME := $(shell uname)

ifeq ($(UNAME), Darwin)
CFLAGS = -I/opt/homebrew/include
LDFLAGS = -L/opt/homebrew/lib
endif
ifeq ($(UNAME), FreeBSD)
CFLAGS = -I/usr/local/include
LDFLAGS = -L/usr/local/lib
endif

LDLIBS = -lsodium
RM = rm

CFLAGS += -Wall -pedantic -std=c2x -Wextra -Werror

fourpipe: xlib.o ctx.o crypto.o fourpipe.o
	$(CC) $(LDFLAGS) -o fourpipe xlib.o ctx.o crypto.o fourpipe.o $(LDLIBS)

xlib.o: xlib.h xlib.c
	$(CC) $(CFLAGS) -c xlib.c -o xlib.o

ctx.o: xlib.h ctx.h ctx.c
	$(CC) $(CFLAGS) -c ctx.c -o ctx.o

crypto.o: ctx.h xlib.h crypto.h crypto.c
	$(CC) $(CFLAGS) -c crypto.c -o crypto.o

fourpipe.o: ctx.h xlib.h crypto.h fourpipe.c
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
	echo "00000001" | tr -d '\n' >"$(TD)/id"
	echo "Meet at dawn." >"$(TD)/plaintext"
	cat "$(TD)/ss1" "$(TD)/id" "$(TD)/plaintext" | \
	FOURPIPE_OP="encrypt" ./fourpipe >"$(TD)/encrypted"
	cat "$(TD)/ss2" "$(TD)/id" "$(TD)/encrypted" | \
	FOURPIPE_OP="decrypt" ./fourpipe >"$(TD)/decrypted"
	cmp -s "$(TD)/plaintext" "$(TD)/decrypted"
	$(RM) -rf "$(TD)"

doclint: fourpipe.1
	mandoc -T lint -W warning fourpipe.1

docpreview: fourpipe.1
	mandoc -O width=80 fourpipe.1 | less

clean:
	$(RM) -f xlib.o ctx.o crypto.o fourpipe.o fourpipe

