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

#ifndef FOURPIPE_CTX_H
#define FOURPIPE_CTX_H

// see PIPE_BUF in pipe(7) man page
#define PIPE_BUF_LEN 4096

// shortening the constant names, value equality asserted in fn implementation
#define PK_LEN 1216
#define SK_LEN 32
#define SS_LEN 32
#define CT_LEN 1120
#define MK_LEN 32
#define NONCE_LEN 24
#define MAC_LEN 16

// subkey_id in hex, nonce and mac in binary
#define MSG_MAX_LEN (PIPE_BUF_LEN - (sizeof(u64)*2) - NONCE_LEN - MAC_LEN)

struct in_ctx {
	u64 subkey_id;
	size_t plaintext_len;
	u8 plaintext[MSG_MAX_LEN];
};

struct out_ctx {
	u64 subkey_id;
	u8 nonce[NONCE_LEN];
	u8 mac[MAC_LEN];
	size_t ciphertext_len;
	u8 ciphertext[MSG_MAX_LEN];
};

int print_in_ctx(const struct in_ctx*);
int scan_in_ctx(struct in_ctx*);
int print_out_ctx(const struct out_ctx*);
int scan_out_ctx(struct out_ctx*);

#endif // FOURPIPE_CTX_H

