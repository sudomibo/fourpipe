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

#include <sodium.h>
#include "xlib.h"
#include "crypto.h"

static const char tag[] = {
	'f', 'o', 'u', 'r', 'p', 'i', 'p', 'e'
};

int init_crypto() {
	if (sodium_init() == -1)
		return sodium_init_failed;

	return fine;
}

static void write_key_or_die(FILE *file, u8 *key, size_t len) {
	if (fwrite(key, len, 1, file) != 1) {
		sodium_memzero(key, len);
		abort(); // cannot recover
	}
	sodium_memzero(key, len);
}

int create_kem_keypair() {
	_Static_assert(PK_LEN == crypto_kem_PUBLICKEYBYTES,
		"PK_LEN incorrect");
	_Static_assert(SK_LEN == crypto_kem_SECRETKEYBYTES,
		"SK_LEN incorrect");
	u8 pk[PK_LEN];
	u8 sk[SK_LEN];
	// (long term) public key file name; where to generate
	struct cs *pn __attribute__((cleanup(xcs_free))) = xcs_alloc();
	if (pn == NULL)
		return out_of_memory;
	int rc = xgetenv("FOURPIPE_PN", pn);
	if (rc != fine)
		return rc;
	// (long term) private key file name; where to generate
	struct cs *sn __attribute__((cleanup(xcs_free))) = xcs_alloc();
	if (sn == NULL)
		return out_of_memory;
	rc = xgetenv("FOURPIPE_SN", sn);
	if (rc != fine)
		return rc;
	FILE* pk_f __attribute__((cleanup(xfclose))) = fopen(pn->value, "wx");
	FILE* sk_f __attribute__((cleanup(xfclose))) = fopen(sn->value, "wx");
	if (pk_f == NULL || sk_f == NULL)
		return pk_or_sk_file_not_created;
	if (crypto_kem_keypair(pk, sk) != 0)
		return crypto_kem_keypair_failed;
	write_key_or_die(pk_f, pk, sizeof(pk));
	write_key_or_die(sk_f, sk, sizeof(sk));

	return fine;
}

int propose_shared_secret(u8 shared_secret[static SS_LEN],
		u8 ciphertext[static CT_LEN]) {
	_Static_assert(SS_LEN == crypto_kem_SHAREDSECRETBYTES,
		"SS_LEN incorrect");
	_Static_assert(CT_LEN == crypto_kem_CIPHERTEXTBYTES,
		"CT_LEN incorrect");
	_Static_assert(PK_LEN == crypto_kem_PUBLICKEYBYTES,
		"PK_LEN incorrect");
	u8 pk[PK_LEN];

	// (long term) public key file name; usually from peer
	struct cs *pn __attribute__((cleanup(xcs_free))) = xcs_alloc();
	if (pn == NULL)
		return out_of_memory;
	int rc = xgetenv("FOURPIPE_PN", pn);
	if (rc != fine)
		return rc;
	FILE* pk_f __attribute__((cleanup(xfclose))) = fopen(pn->value, "r");
	if (pk_f == NULL)
		return pk_file_not_opened;
	if (fread(pk, PK_LEN, 1, pk_f) != 1)
		abort(); // cannot recover
	if (crypto_kem_enc(ciphertext, shared_secret, pk) != 0)
		return shared_secret_not_created;
	_Static_assert((CT_LEN + SS_LEN) * 2 + 1 < PIPE_BUF_LEN,
		"Would not fit PIPE_BUF_LEN");
	
	return fine;
}

int extract_shared_secret(const u8 ciphertext[static CT_LEN],
		u8 shared_secret[static SS_LEN]) {
	_Static_assert(CT_LEN == crypto_kem_CIPHERTEXTBYTES,
		"CT_LEN incorrect");
	_Static_assert(SS_LEN == crypto_kem_SHAREDSECRETBYTES,
		"SS_LEN incorrect");
	_Static_assert(SK_LEN == crypto_kem_SECRETKEYBYTES,
		"SK_LEN incorrect");
	u8 sk[SK_LEN];

	// (long term) secret key file name
	struct cs *sn __attribute__((cleanup(xcs_free))) = xcs_alloc();
	if (sn == NULL)
		return out_of_memory;
	int rc = xgetenv("FOURPIPE_SN", sn);
	if (rc != fine)
		return rc;
	FILE* sk_f __attribute__((cleanup(xfclose))) = fopen(sn->value, "r");
	if (sk_f == NULL)
		return could_not_open_secret_key_file;
	if (fread(sk, SK_LEN, 1, sk_f) != 1)
		abort(); // cannot recover
	if (crypto_kem_dec(shared_secret, ciphertext, sk) != 0) {
		sodium_memzero(sk, SK_LEN);
		return could_not_decapsulate_ciphertext;
	}
	sodium_memzero(sk, SK_LEN);

	return fine;
}

int encrypt(const u8 shared_secret[static SS_LEN],
		const struct in_ctx* p, struct out_ctx* c) {
	if (p == NULL || c == NULL)
		return null_arg;
	_Static_assert(SS_LEN == crypto_kem_SHAREDSECRETBYTES,
		"SS_LEN incorrect");
	_Static_assert(NONCE_LEN == crypto_secretbox_NONCEBYTES,
		"NONCE_LEN is incorrect");
	_Static_assert(MAC_LEN == crypto_secretbox_MACBYTES,
		"MAC_LEN is incorrect");
	if (p->plaintext_len > MSG_MAX_LEN - 1)
		return message_too_big;
	_Static_assert(crypto_kdf_KEYBYTES == SS_LEN,
		"Shared secret used as master key, needs to match");
	_Static_assert(MK_LEN == crypto_secretbox_KEYBYTES,
		"MK_LEN is incorrect");
	_Static_assert(sizeof(tag) == crypto_kdf_CONTEXTBYTES,
		"Ctx should be crypto_kdf_CONTEXTBYTES long");
	u8 key[MK_LEN];
	if (p->subkey_id > (1ULL << 48))
		return subkey_too_big;
	if (crypto_kdf_derive_from_key(key, MK_LEN, p->subkey_id,
		tag, shared_secret) != 0)
		return could_not_derive_key;
	randombytes_buf(c->nonce, NONCE_LEN);
	if (crypto_secretbox_detached(c->ciphertext,
		c->mac, p->plaintext, p->plaintext_len,
		c->nonce, key) != 0) {
		sodium_memzero(key, MK_LEN);
		return encryption_failed;
	}
	sodium_memzero(key, MK_LEN);
	c->ciphertext_len = p->plaintext_len;

	return fine;
}

int decrypt(const u8 shared_secret[static SS_LEN],
		const struct out_ctx* c, struct in_ctx* p) {
	if (c == NULL || p == NULL)
		return null_arg;
	_Static_assert(SS_LEN == crypto_kem_SHAREDSECRETBYTES,
		"SS_LEN is incorrect");
	_Static_assert(NONCE_LEN == crypto_secretbox_NONCEBYTES,
		"NONCE_LEN is incorrect");
	_Static_assert(MAC_LEN == crypto_secretbox_MACBYTES,
		"MAC_LEN is incorrect");
	if (c->ciphertext_len > MSG_MAX_LEN - 1)
		return message_too_big;
	_Static_assert(crypto_kdf_KEYBYTES == SS_LEN,
		"Shared secret used as master key, needs to match");
	_Static_assert(MK_LEN == crypto_secretbox_KEYBYTES,
		"MK_LEN is incorrect");
	_Static_assert(sizeof(tag) == crypto_kdf_CONTEXTBYTES,
		"Ctx should be crypto_kdf_CONTEXTBYTES long");
	u8 key[MK_LEN];
	if (c->subkey_id > (1ULL << 48))
		return subkey_too_big;
	if (crypto_kdf_derive_from_key(key, MK_LEN, c->subkey_id,
		tag, shared_secret) != 0)
		return could_not_derive_key;
	if (crypto_secretbox_open_detached(p->plaintext, c->ciphertext,
		c->mac, c->ciphertext_len, c->nonce, key) != 0) {
		sodium_memzero(key, MK_LEN);
		return decryption_failed;
	}
	sodium_memzero(key, MK_LEN);
	p->plaintext_len = c->ciphertext_len;

	return fine;
}

