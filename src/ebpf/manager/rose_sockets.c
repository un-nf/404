// SPDX-License-Identifier: AGPL-3.0-only
#include "rose_sockets.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static int hex(const char *s, size_t width)
{
	return strspn(s, "0123456789abcdefABCDEF") == width;
}

/* /proc/net/tcp6 prints four native-endian u32s. Preserve their memory order. */
static int endpoint(const char *s, unsigned int words, struct rose_endpoint *out)
{
	const size_t n = words * 8;
	if (strlen(s) != n + 5 || s[n] != ':' || !hex(s, n) || !hex(s+n+1, 4))
		return -1;
	memset(out, 0, sizeof(*out));
	for (size_t i = 0; i < words; ++i) {
		char buf[9] = {0};
		memcpy(buf, s + i * 8, 8);
		uint32_t word = strtoul(buf, NULL, 16);
		memcpy(out->address + i * 4, &word, 4);
	}
	out->port = htons(strtoul(s + n + 1, NULL, 16));
	return 0;
}

static int compare(const void *left, const void *right)
{
	const struct rose_sock_entry *a = left, *b = right;
	int c = memcmp(a->local.address, b->local.address, 16);
	if (!c) c = memcmp(a->remote.address, b->remote.address, 16);
	if (!c) c = (int)a->local.port - (int)b->local.port;
	if (!c) c = (int)a->remote.port - (int)b->remote.port;
	return c;
}

int rose_parse_sockets(FILE *f, int family, struct rose_sock_entry *out, int max)
{
	char line[512];
	int n = 0;
	unsigned int words = family == 4 ? 1 : 4;
	if ((family != 4 && family != 6) || !fgets(line, sizeof(line), f) ||
	    !strchr(line, '\n') || !strstr(line, "local_address") || !strstr(line, "st"))
		return -1;
	while (fgets(line, sizeof(line), f)) {
		char local[64], remote[64], state[8], slot[16];
		struct rose_sock_entry row;
		if (!strchr(line, '\n') ||
		    sscanf(line, " %15[0-9]: %63s %63s %7s", slot, local, remote, state) != 4 ||
		    strlen(state) != 2 || !hex(state, 2) ||
		    endpoint(local, words, &row.local) || endpoint(remote, words, &row.remote))
			return -1;
		if (!strcmp(state, "06")) /* TIME_WAIT */
			continue;
		if (n >= max)
			return -1;
		out[n++] = row;
	}
	if (ferror(f))
		return -1;
	qsort(out, n, sizeof(*out), compare);
	return n;
}

int rose_load_sockets(int family, struct rose_sock_entry *out, int max)
{
	FILE *f = fopen(family == 4 ? "/proc/net/tcp" : "/proc/net/tcp6", "re");
	if (!f)
		return (family == 6 && errno == ENOENT) ? 0 : -1;
	int n = rose_parse_sockets(f, family, out, max);
	return fclose(f) ? -1 : n;
}

int rose_pin_is_live(const struct rose_flow_key *fk,
		     const struct rose_sock_entry *v4, int n4,
		     const struct rose_sock_entry *v6, int n6)
{
	struct rose_sock_entry query = {0};
	if (n4 < 0 || n6 < 0 || (fk->family != 4 && fk->family != 6))
		return 1;
	int len = fk->family == 4 ? 4 : 16;
	memcpy(query.local.address, fk->saddr, len);
	memcpy(query.remote.address, fk->daddr, len);
	query.local.port = fk->sport;
	query.remote.port = fk->dport;
	return bsearch(&query, fk->family == 4 ? v4 : v6,
		       fk->family == 4 ? n4 : n6, sizeof(query), compare) != NULL;
}
