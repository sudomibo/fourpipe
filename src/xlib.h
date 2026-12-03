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

#ifndef FOURPIPE_XLIB_H
#define FOURPIPE_XLIB_H

#include <stdio.h>

// in this project we avoid boundless loops
#define LOOP_MAX 8192

typedef unsigned char u8;
typedef unsigned long long u64;

// named return codes
enum return_code {
	fine = 0,
	sodium_init_failed,
	env_var_not_found,
	reached_limits,
	out_of_memory,
	null_arg,
	are_equal,
	not_equal,
	unknown_op,
	pk_or_sk_file_not_created,
	crypto_kem_keypair_failed,
	pk_file_not_opened,
	could_not_print,
	could_not_flush_stream,
	shared_secret_not_created,
	could_not_scan_completely,
	could_not_open_secret_key_file,
	could_not_decapsulate_ciphertext,
	bad_subkey_read,
	subkey_too_big,
	bad_read,
	message_too_big,
	could_not_derive_key,
	encryption_failed,
	bad_write,
	decryption_failed,
};

// counted string
struct cs {
	size_t count;
	char *value;
};

void xfclose(FILE**);
struct cs* xcs_alloc();
void xcs_free(struct cs**);
int xcs_from_nts(const char*, struct cs*);
int xcs_equal_nts(const struct cs*, const char*);
int xgetenv(const char*, struct cs*);
int print_hex(const u8*, size_t);
int print_separator();
int scan_hex(u8*, size_t);

#endif // FOURPIPE_XLIB_H

