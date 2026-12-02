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

#define _POSIX_C_SOURCE 200809L

#include <stdlib.h>
#include <string.h>
#include "xlib.h"

void xfclose(FILE** file) {
	// assume __attribute_(cleanup) semantics
	if (file == NULL || *file == NULL)
		return;
	(void) fclose(*file); // rc ignored; not much we can do
}

struct cs* xcs_alloc() {
	return (struct cs*)calloc(1, sizeof(struct cs));
}

void xcs_free(struct cs** cs) {
	// assume __attribute__(cleanup) semantics
	if (cs == NULL || *cs == NULL)
		return;
	free((*cs)->value);
	(*cs)->value = NULL;
	free(*cs);
}

int xcs_from_nts(const char* str, struct cs* cs) {
	if (str == NULL || cs == NULL)
		return null_arg;
	size_t count = strnlen(str, LOOP_MAX);
	if (count == LOOP_MAX || count < 1)
		return reached_limits;
	if (cs->count > 0)
		free(cs->value);
	cs->count = count;
	cs->value = (char*)calloc(cs->count + 1, sizeof(char));
	if (cs->value == NULL)
		return out_of_memory;
	// value truncation is a preferred over boundless loops
	memcpy(cs->value, str, cs->count);
	
	return fine;
}

int xcs_equal_nts(const struct cs* cs, const char* str) {
	if (cs == NULL || str == NULL)
		return null_arg;
	size_t len = strnlen(str, LOOP_MAX);
	if (cs->count != len)
		return not_equal;
	int rc = strncmp(cs->value, str, cs->count);
	if (rc == 0)
		return are_equal;
	
	return not_equal;
}

int xgetenv(const char* name, struct cs* cs) {
	if (name == NULL || cs == NULL)
		return null_arg;
	char* r = getenv(name);
	if (r == NULL)
		return env_var_not_found;
	int rc = xcs_from_nts(r, cs);
	if (rc != fine)
		return rc;

	return fine;
}

int print_hex(const u8* b, size_t len) {
	// it is assumed argument 'b' is valid and of length 'len'
	size_t i;
	for (i = 0; i < len; ++i) {
		if (printf("%02hhx", b[i]) < 1)
			return could_not_print;
	}
	if (fflush(stdout) != 0)
		return could_not_flush_stream;
	
	return fine;
}

int print_separator() {
	if (printf("_") < 1)
		return could_not_print;
	if (fflush(stdout) != 0)
		return could_not_flush_stream;
	
	return fine;
}

int scan_hex(u8* b, size_t len) {
	// it is assumed argument 'b' is valid and of length 'len'
	size_t i;
	int rc;
	u8 c;
	for (i = 0; i < len; ++i) {
		rc = scanf("%02hhx", &c);
		if (rc == 1)
			b[i] = c;
		else
			break;
	}
	if (i != len)
		return could_not_scan_completely;
	
	return fine;
}

