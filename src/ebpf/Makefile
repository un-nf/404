#   make            host BPF objects + manager + bundle tool
#   make bpf        host BPF objects (egress, TS ingress, sockops)
#   make manifest   (re)generate the .sha256 files for host BPF objects
#                   for the load-time
#                   object hash checks (plan section 11 item 8; the
#                   total-coverage rule is A45: every object any Rose
#                   component loads carries a manifest), PLUS the
#                   rose_gen binary, whose manifest lets
#                   rose_cohere.sh authenticate the settings
#                   verifier it resolves through ROSE_GEN before
#                   trusting it (EXT-AUDIT-1 residual, Phase 4).
#
# The architecture macro follows the HOST architecture: the x86 hardcoding
# in the Version C/D Makefiles was one of the three real ARM breaks found
# in the archaeology. Never hardcode __TARGET_ARCH_* here.

ARCH := $(shell uname -m)
ifeq ($(ARCH),aarch64)
TARGET_ARCH := arm64
MULTIARCH := aarch64-linux-gnu
else ifeq ($(ARCH),x86_64)
TARGET_ARCH := x86
MULTIARCH := x86_64-linux-gnu
else
$(error unsupported host architecture: $(ARCH))
endif

# Toolchain pin: supported BPF clang is
# 18 or 19. A newer compiler can produce bytecode that compiles
# successfully but exceeds the target verifier's complexity
# limit. Any CLANG override is checked before an object builds.
CLANG ?= clang-18
CC ?= gcc
export SOURCE_DATE_EPOCH ?= 0
export ZERO_AR_DATE := 1

BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_$(TARGET_ARCH) \
	-Wall -Wextra -Wno-unused-parameter -Wdate-time \
	-ffile-prefix-map=$(CURDIR)=. -no-canonical-prefixes
BPF_INCLUDES := -I./bpf -I/usr/include -I/usr/include/$(MULTIARCH)

USER_CFLAGS := -O2 -g -Wall -Wextra -Wdate-time \
	-ffile-prefix-map=$(CURDIR)=. -I./bpf -I./manager
USER_LIBS := -lbpf -lelf -lz
MANAGER_SRC := manager/rose_sockets.c manager/rose_manager.c manager/rose_state.c manager/rose_input.c manager/sha256.c
MANAGER_HEADERS := manager/rose_sockets.h manager/rose_attach.inc manager/rose_state.h manager/rose_input.h manager/sha256.h bpf/rose_abi.h rose_canonical.h

BPF_SRC := bpf/rose_tc.bpf.c
BPF_OBJ := rose_tc.bpf.o
BPF_OBJ_TS := rose_ts_ingress.bpf.o
BPF_OBJ_SOCKOPS := rose_sockops.bpf.o
BPF_HDRS := bpf/rose_abi.h bpf/rose_common.h bpf/maps.h bpf/parse.h \
	bpf/tcp_opts.h bpf/csum.h bpf/syn_template.h bpf/treat.h

.PHONY: all bpf user manifest \
	clean check-clang check-libbpf

all: bpf user manifest


check-clang:
	@v=$$($(CLANG) --version 2>/dev/null | head -1); \
	major=$$(printf '%s' "$$v" | sed -n 's/.*clang version \([0-9][0-9]*\).*/\1/p'); \
	if [ -z "$$major" ]; then \
		echo "check-clang: cannot parse a clang version from: $$v" >&2; exit 1; \
	fi; \
	if [ "$$major" -lt 18 ] || [ "$$major" -gt 19 ]; then \
		echo "check-clang: unsupported BPF clang major $$major ($$v); supported range is 18..19 (clang 22 crossed the 6.18 verifier limit)" >&2; exit 1; \
	fi; \
	echo "check-clang: $$v (supported range 18..19)"

check-libbpf:
	@command -v pkg-config >/dev/null 2>&1 || { \
		echo "check-libbpf: pkg-config is required to verify the libbpf >= 1.3 TCX floor" >&2; exit 1; \
	}; \
	if ! pkg-config --atleast-version=1.3 libbpf; then \
		echo "check-libbpf: libbpf $$(pkg-config --modversion libbpf 2>/dev/null || echo unknown) is too old; TCX requires >= 1.3" >&2; exit 1; \
	fi; \
	echo "check-libbpf: $$(pkg-config --modversion libbpf) (TCX floor 1.3)"

bpf: check-clang $(BPF_OBJ) $(BPF_OBJ_TS) $(BPF_OBJ_SOCKOPS)


$(BPF_OBJ): $(BPF_SRC) $(BPF_HDRS) | check-clang
	$(CLANG) $(BPF_CFLAGS) $(BPF_INCLUDES) -c $< -o $@

rose_docker.bpf.o: $(BPF_SRC) $(BPF_HDRS) | check-clang
	$(CLANG) $(BPF_CFLAGS) $(BPF_INCLUDES) -DROSE_DOCKER_ADMISSION -c $< -o $@

$(BPF_OBJ_TS): bpf/rose_ts_ingress.bpf.c $(BPF_HDRS) | check-clang
	$(CLANG) $(BPF_CFLAGS) $(BPF_INCLUDES) -c $< -o $@

$(BPF_OBJ_SOCKOPS): bpf/rose_sockops.bpf.c | check-clang
	$(CLANG) $(BPF_CFLAGS) $(BPF_INCLUDES) -c $< -o $@

user: check-libbpf manager/rose_manager tools/mk_bundle tools/abi_check tools/rose_gen


manager/rose_manager: $(MANAGER_SRC) $(MANAGER_HEADERS)
	$(CC) $(USER_CFLAGS) $(MANAGER_SRC) -o $@ $(USER_LIBS)

tools/mk_bundle: tools/mk_bundle.c manager/sha256.c manager/sha256.h bpf/rose_abi.h
	$(CC) $(USER_CFLAGS) tools/mk_bundle.c manager/sha256.c -o $@

tools/abi_check: tools/abi_check.c bpf/rose_abi.h
	$(CC) $(USER_CFLAGS) tools/abi_check.c -o $@

tools/rose_gen: tools/rose_gen.c tools/json_min.h manager/sha256.c manager/sha256.h bpf/rose_abi.h rose_canonical.h
	$(CC) $(USER_CFLAGS) tools/rose_gen.c manager/sha256.c -o $@

# Test-only manager build with the readback fault-injection hook
# (checker pass-4 latch-trigger residual). Never part of `all`.
fault-manager: check-libbpf manager/rose_manager_fault

manager/rose_manager_fault: $(MANAGER_SRC) $(MANAGER_HEADERS)
	$(CC) $(USER_CFLAGS) -DROSE_FAULT_INJECT_READBACK $(MANAGER_SRC) -o $@ $(USER_LIBS)

manifest: check-clang $(BPF_OBJ) $(BPF_OBJ_TS) $(BPF_OBJ_SOCKOPS) tools/rose_gen
	sha256sum $(BPF_OBJ) | awk '{print $$1}' > $(BPF_OBJ).sha256
	sha256sum $(BPF_OBJ_TS) | awk '{print $$1}' > $(BPF_OBJ_TS).sha256
	sha256sum $(BPF_OBJ_SOCKOPS) | awk '{print $$1}' > $(BPF_OBJ_SOCKOPS).sha256
	sha256sum tools/rose_gen | awk '{print $$1}' > tools/rose_gen.sha256

clean:
	rm -f rose_docker.bpf.o $(BPF_OBJ) $(BPF_OBJ_TS) $(BPF_OBJ_SOCKOPS) \
		$(BPF_OBJ).sha256 $(BPF_OBJ_TS).sha256 \
		$(BPF_OBJ_SOCKOPS).sha256 manager/rose_manager \
		manager/rose_manager_fault \
		tools/mk_bundle tools/abi_check tools/rose_gen \
		tools/rose_gen.sha256

.PHONY: check-input
check-input:
	@set -eu; tmp=$$(mktemp); trap 'rm -f "$$tmp"' EXIT; \
	$(CC) $(USER_CFLAGS) manager/input_check.c manager/rose_input.c -o "$$tmp"; \
	"$$tmp"; \
	$(CC) $(USER_CFLAGS) manager/socket_check.c manager/rose_sockets.c -o "$$tmp"; \
	"$$tmp"
