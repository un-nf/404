// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <stdio.h>
#include <stdint.h>
#include "rose_abi.h"

#define ROSE_MAX_SOCKETS 65536
struct rose_endpoint { uint8_t address[16]; uint16_t port; };
struct rose_sock_entry { struct rose_endpoint local, remote; };

int rose_parse_sockets(FILE *, int, struct rose_sock_entry *, int);
int rose_load_sockets(int, struct rose_sock_entry *, int);
int rose_pin_is_live(const struct rose_flow_key *,
                     const struct rose_sock_entry *, int,
                     const struct rose_sock_entry *, int);
