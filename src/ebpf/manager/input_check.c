// SPDX-License-Identifier: AGPL-3.0-only
#include "rose_input.h"
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/stat.h>

int main(void)
{
	char text[64], dir[] = "/tmp/rose-input-XXXXXX";
	unsigned long value;
	const char *invalid[] = {"", " ", "-1", "+1", "0x", "01x", "12 ", "18446744073709551616"};
	for (size_t i = 0; i < sizeof(invalid) / sizeof(*invalid); ++i)
		assert(parse_unsigned_arg(invalid[i], ULONG_MAX, &value) != 0);
	for (unsigned long i = 0; i <= 65536; ++i) {
		snprintf(text, sizeof(text), "%lu", i);
		assert(!parse_unsigned_arg(text, i, &value) && value == i);
		if (i)
			assert(parse_unsigned_arg(text, i - 1, &value) != 0);
	}
	assert(mkdtemp(dir) && chdir(dir) == 0);
	assert(symlink("/dev/null", "link") == 0 && mkfifo("pipe", 0600) == 0);
	size_t n;
	assert(!read_file("link", 64, &n) && !read_file("pipe", 64, &n));
	assert(unlink("link") == 0 && unlink("pipe") == 0);
	assert(chdir("/") == 0 && rmdir(dir) == 0);
	puts("PASS numeric bounds and special file refusal");
	return 0;
}
