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

#include <stddef.h>

#include "xlib.h"
#include "crypto.h"
#include "ctx.h"

int main(int, char **) {
	int rc = init_crypto();
	if (rc != fine)
		return rc;
	struct cs *op __attribute__((cleanup(xcs_free))) = xcs_alloc();
	if (op == NULL)
		return out_of_memory;
	rc = xgetenv("FOURPIPE_OP", op);
	if (rc != fine)
		return rc;
	
	if (xcs_equal_nts(op, "create_kem_keypair") == are_equal)
		return create_kem_keypair();
	else if (xcs_equal_nts(op, "propose_shared_secret") == are_equal) {
		u8 ss[SS_LEN];
		u8 ct[CT_LEN];
		rc = propose_shared_secret(ss, ct);
		if (rc != fine)
			return rc;
		rc = print_hex(ss, SS_LEN);
		if (rc != fine)
			return rc;
		rc = print_separator();
		if (rc != fine)
			return rc;
		rc = print_hex(ct, CT_LEN);
		if (rc != fine)
			return rc;
	}
	else if (xcs_equal_nts(op, "extract_shared_secret") == are_equal) {
		u8 ct[CT_LEN];
		u8 ss[SS_LEN];
		rc = scan_hex(ct, CT_LEN);
		if (rc != fine)
			return rc;
		rc = extract_shared_secret(ct, ss);
		if (rc != fine)
			return rc;
		rc = print_hex(ss, SS_LEN);
		if (rc != fine)
			return rc;
	}
	else if (xcs_equal_nts(op, "encrypt") == are_equal) {
		u8 ss[SS_LEN];
		rc = scan_hex(ss, SS_LEN);
		struct in_ctx p;
		rc = scan_in_ctx(&p);
		if (rc != fine)
			return rc;
		struct out_ctx c;
		rc = encrypt(ss, &p, &c);
		if (rc != fine)
			return rc;
		rc = print_out_ctx(&c);
		if (rc != fine)
			return rc;
	}
	else if (xcs_equal_nts(op, "decrypt") == are_equal) {
		u8 ss[SS_LEN];
		rc = scan_hex(ss, SS_LEN);
		struct out_ctx c;
		rc = scan_out_ctx(&c);
		if (rc != fine)
			return rc;
		struct in_ctx p;
		rc = decrypt(ss, &c, &p);
		if (rc != fine)
			return rc;
		rc = print_in_ctx(&p);
		if (rc != fine)
			return rc;
	}
	else
		return unknown_op;

	return fine;
}
