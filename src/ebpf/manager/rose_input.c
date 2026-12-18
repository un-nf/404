#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#include "rose_input.h"

void hex_encode(const uint8_t *in, size_t len, char *out)
{
	static const char hexd[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < len; i++) {
		out[i * 2] = hexd[in[i] >> 4];
		out[i * 2 + 1] = hexd[in[i] & 0xf];
	}
	out[len * 2] = '\0';
}

int hex_decode_byte(const char *s, uint8_t *out)
{
	int hi, lo;

	if (s[0] >= '0' && s[0] <= '9') hi = s[0] - '0';
	else if (s[0] >= 'a' && s[0] <= 'f') hi = s[0] - 'a' + 10;
	else if (s[0] >= 'A' && s[0] <= 'F') hi = s[0] - 'A' + 10;
	else return -1;
	if (s[1] >= '0' && s[1] <= '9') lo = s[1] - '0';
	else if (s[1] >= 'a' && s[1] <= 'f') lo = s[1] - 'a' + 10;
	else if (s[1] >= 'A' && s[1] <= 'F') lo = s[1] - 'A' + 10;
	else return -1;
	*out = (uint8_t)((hi << 4) | lo);
	return 0;
}

int open_regular_file(const char *path, int flags)
{
	struct stat st;
	int fd = open(path, flags | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);

	if (fd < 0)
		return -1;
	if (fstat(fd, &st) != 0) {
		int saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}
	if (!S_ISREG(st.st_mode)) {
		close(fd);
		errno = EINVAL;
		return -1;
	}
	return fd;
}

uint8_t *read_file(const char *path, size_t max_len, size_t *out_len)
{
	int fd = open_regular_file(path, O_RDONLY);
	FILE *f;
	uint8_t *buf;
	long len;

	if (fd < 0)
		return NULL;
	f = fdopen(fd, "rb");
	if (!f) {
		close(fd);
		return NULL;
	}
	if (fseek(f, 0, SEEK_END) != 0) {
		fclose(f);
		return NULL;
	}
	len = ftell(f);
	if (len < 0 || fseek(f, 0, SEEK_SET) != 0) {
		fclose(f);
		return NULL;
	}
	if ((uintmax_t)len > max_len) {
		fclose(f);
		errno = EFBIG;
		return NULL;
	}
	buf = malloc((size_t)len ? (size_t)len : 1);
	if (!buf) {
		fclose(f);
		return NULL;
	}
	if (len > 0 && fread(buf, 1, (size_t)len, f) != (size_t)len) {
		free(buf);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*out_len = (size_t)len;
	return buf;
}

/* Reject signs, overflow, leading whitespace and partly parsed numbers. */
int parse_unsigned_arg(const char *text, unsigned long ceiling, unsigned long *out)
{
	char *end = NULL;
	unsigned long value;
	if (!text || *text < '0' || *text > '9')
		return -1;
	errno = 0;
	value = strtoul(text, &end, 0);
	if (errno || !end || *end || value > ceiling)
		return -1;
	*out = value;
	return 0;
}
