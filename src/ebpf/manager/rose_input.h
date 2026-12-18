#ifndef ROSE_MANAGER_INPUT_H
#define ROSE_MANAGER_INPUT_H

#include <stddef.h>
#include <stdint.h>

int parse_unsigned_arg(const char *text, unsigned long ceiling, unsigned long *out);
void hex_encode(const uint8_t *in, size_t len, char *out);
int hex_decode_byte(const char *s, uint8_t *out);
int open_regular_file(const char *path, int flags);
uint8_t *read_file(const char *path, size_t max_len, size_t *out_len);

#endif
