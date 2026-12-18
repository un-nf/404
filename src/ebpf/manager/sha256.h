/* Minimal SHA-256 (FIPS 180-4) for the manager's object hash check and
 * the bundle profile digest. Written for this project; verified against
 * sha256sum in the test harness. */
#pragma once

#include <stddef.h>
#include <stdint.h>

struct rose_sha256_ctx {
	uint32_t state[8];
	uint64_t bitlen;
	uint8_t data[64];
	uint32_t datalen;
};

void rose_sha256_init(struct rose_sha256_ctx *ctx);
void rose_sha256_update(struct rose_sha256_ctx *ctx, const uint8_t *data,
			size_t len);
void rose_sha256_final(struct rose_sha256_ctx *ctx, uint8_t hash[32]);
/* One-shot convenience: hash a whole buffer. */
void rose_sha256(const uint8_t *data, size_t len, uint8_t hash[32]);