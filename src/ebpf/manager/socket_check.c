// SPDX-License-Identifier: AGPL-3.0-only
#include "rose_sockets.h"
#include <assert.h>
#include <arpa/inet.h>
#include <string.h>

#define HEADER "sl local_address rem_address st\n"
#define ROW "1: 0100007F:0050 0200007F:0016 01\n"
static struct rose_sock_entry table[4];
static int parse(const char *s, int family)
{
	FILE *f = fmemopen((void *)s, strlen(s), "r");
	assert(f);
	int n = rose_parse_sockets(f, family, table, 4);
	fclose(f);
	return n;
}
int main(void)
{
	assert(parse(HEADER ROW ROW ROW ROW ROW, 4) < 0);
	assert(parse("", 4) < 0);
	assert(parse(HEADER "1: 0100007G:0050 0200007F:0016 01\n", 4) < 0);
	assert(parse(HEADER ROW "2: broken", 4) < 0);
	assert(parse(HEADER ROW "2: 0100007F:0050 0200007F:0016 06\n", 4) == 1);
	struct rose_flow_key k = {.family=4, .sport=htons(80), .dport=htons(22)};
	inet_pton(AF_INET, "127.0.0.1", k.saddr);
	inet_pton(AF_INET, "127.0.0.2", k.daddr);
	assert(rose_pin_is_live(&k, table, 1, table, 0));
	k.dport = htons(23);
	assert(!rose_pin_is_live(&k, table, 1, table, 0));
	assert(rose_pin_is_live(&k, table, -1, table, 0));
	assert(parse(HEADER "1: 00000000000000000000000001000000:0050 00000000000000000000000001000000:0017 01\n", 6) == 1);
	k.family = 6;
	inet_pton(AF_INET6, "::1", k.saddr);
	inet_pton(AF_INET6, "::1", k.daddr);
	assert(rose_pin_is_live(&k, table, 0, table, 1));
	return 0;
}
