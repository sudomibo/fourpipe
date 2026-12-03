/*
Copyright (c) 2026, SUSE Software Solutions
Author: Mislav Bozicevic <mislav.bozicevic@suse.com>

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

#include <stdlib.h>
#include <string.h>
#include "xlib.h"
#include "ctx.h"

int print_in_ctx(const struct in_ctx* in) {
	// it is assumed argument 'in' is valid
	if (fwrite(in->plaintext, sizeof(u8), in->plaintext_len, stdout) !=
		in->plaintext_len)
		return bad_write;
	if (fflush(stdout) != 0)
		return could_not_flush_stream;
	
	return fine;
}

int scan_in_ctx(struct in_ctx* in) {
	// it is assumed argument 'in' is valid
	u64 c;
	_Static_assert(sizeof(u64) == 8, "Expected 64-bit to be 8 octets");
	if (scanf("%08llx", &c) != 1)
		return bad_subkey_read;
	if (c > (1ULL << 48))
		return subkey_too_big;
	in->subkey_id = c;
	size_t r = fread(in->plaintext, sizeof(u8), MSG_MAX_LEN, stdin);
	if (r < 1 || r > MSG_MAX_LEN)
		return bad_read;
	in->plaintext_len = r;

	return fine;
}

int print_out_ctx(const struct out_ctx* out) {
	// it is assumed argument 'out' is valid
	if (fwrite(out->nonce, NONCE_LEN, 1, stdout) != 1)
		return bad_write;
	if (fwrite(out->mac, MAC_LEN, 1, stdout) != 1)
		return bad_write;
	if (out->ciphertext_len > MSG_MAX_LEN - 1)
		return message_too_big;
	if (fwrite(out->ciphertext, out->ciphertext_len, 1, stdout) != 1)
		return bad_write;
	if (fflush(stdout) != 0)
		return could_not_flush_stream;
	
	return fine;
}

int scan_out_ctx(struct out_ctx* out) {
	// it is assumed argument 'out' is valid
	u64 c;
	_Static_assert(sizeof(u64) == 8, "Expected 64-bit to be 8 octets");
	if (scanf("%08llx", &c) != 1)
		return bad_subkey_read;
	if (c > (1ULL << 48))
		return subkey_too_big;
	out->subkey_id = c;
	if (fread(out->nonce, NONCE_LEN, 1, stdin) != 1)
		return bad_read;
	if (fread(out->mac, MAC_LEN, 1, stdin) != 1)
		return bad_read;
	size_t r = fread(out->ciphertext, sizeof(u8), MSG_MAX_LEN, stdin);
	if (r < 1 || r > MSG_MAX_LEN)
		return bad_read;
	out->ciphertext_len = r;
	
	return fine;
}
