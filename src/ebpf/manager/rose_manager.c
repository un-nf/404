/*
 * Rose manager: the single privileged writer and loader for the Rose TC
 * egress program (redesign plan section 7 + section 11 hardening rules).
 *
 * Responsibilities, and only these:
 *   - Context guard (B128): confirm UID 0, log boot ID and netns before
 *     trusting any tool result.
 *   - Object provenance (B126/B127, cheap subset): SHA-256 of the BPF
 *     object's bytes must match its build manifest before load, and
 *     the object is opened from those verified bytes, never re-read
 *     by path (Phase 4 integrity batch; see read_verified_object).
 *   - Identity-bound map writes (B129): before writing a bundle, verify
 *     the target map's ABI exactly (ARRAY, 4-byte key, ROSE_BUNDLE_SIZE
 *     value, 1 entry) and, when a program identity is supplied, that the
 *     map belongs to the expected SCHED_CLS program (ID + tag + the
 *     program's referenced map set).
 *   - Update-time uncertainty latch (B129): a write is followed by a
 *     readback memcmp. Any mismatch latches UNCERTAIN and stops: no
 *     retry, no silent restore, no rollback.
 *   - Fail-closed attach: load -> pin maps -> write bundle -> verify
 *     readback -> attach, in that order. There is no code path that
 *     attaches before a valid bundle is in the map (Version D's
 *     zero-profile blackhole is impossible through this tool).
 *   - Attach is TCX-first (kernel >= 6.6; checker pass 2 C-1): TCX
 *     links are fd-owned and cannot be detached by a peer
 *     CAP_BPF+CAP_NET_ADMIN process, unlike classic tc filters. The
 *     link is pinned under the pin dir. The classic exact slot
 *     (chain 0, priority 40404, handle 0x404) is kept only as the
 *     documented pre-6.6 fallback. Strict coexistence (B-2d) audits
 *     BOTH worlds: any foreign TCX egress program or classic egress
 *     filter refuses activation; foreign objects are never removed.
 *   - Pin privacy (F-1): pin dir must be 0700 root-owned, pins 0600;
 *     the manager refuses to run otherwise. Capability posture (F-2):
 *     designed for CAP_BPF + CAP_NET_ADMIN only, NoNewPrivileges set,
 *     effective set logged.
 *   - fd identity (F-8): writes go through the exact fd that was
 *     verified; IDs and pin paths are never re-resolved between
 *     verification and write.
 *
 * Subcommands:
 *   load-attach --iface IF --obj OBJ --bundle BIN [--pin-dir DIR]
 *   apply       --bundle BIN [--pin-dir DIR] [--prog-id N --prog-tag HEX]
 *   status      [--pin-dir DIR]
 *   detach      --iface IF [--pin-dir DIR]
 *   watch       [--pin-dir DIR] [--out FILE] [--interval SEC]
 *               [--iterations N] [--settings FILE]
 *
 * Exit codes: 0 ok, 1 usage/validation, 2 load/attach failure,
 *             3 UNCERTAIN (readback mismatch, latched),
 *             5 watch verdict: NOT protected,
 *             6 watch verdict: DIVERGED (bundle and stack
 *             disagree, EXT-AUDIT-2).
 */

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <linux/netlink.h>
#include <linux/openat2.h>
#include <linux/rtnetlink.h>
#include <time.h>
#include <ctype.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <sys/wait.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "rose_abi.h"
#include "sha256.h"
#include "rose_state.h"
#include "rose_input.h"
#include "rose_sockets.h"
#include "../rose_canonical.h"

#define ROSE_PIN_DIR_DEFAULT "/sys/fs/bpf/404"
#define ROSE_PROG_NAME "rose_tc_egress"
#define ROSE_BUNDLE_MAP_NAME "rose_bundle_map"
#define ROSE_STATS_MAP_NAME "rose_stats_map"
#define ROSE_TC_PRIORITY 40404
#define ROSE_TC_HANDLE 0x404
#define ROSE_LINK_NAME "rose_tc_link"
#define ROSE_TS_LINK_NAME "rose_ts_link"
#define ROSE_TS_PROG_NAME "rose_ts_ingress"
#define ROSE_SCRATCH_MAP_NAME "rose_scratch_map"
#define ROSE_FLOW_MAP_NAME "rose_flow_map"
#define ROSE_ACTIVE_MAP_NAME "rose_active_gen_map"
#define ROSE_FLOW_SCRATCH_MAP_NAME "rose_flow_scratch_map"
#define ROSE_CFG_MAP_NAME "rose_attach_cfg_map"

/* ------------------------------------------------------------------ */
/* Small utilities                                                     */
/* ------------------------------------------------------------------ */

/* Subprocess discipline: no shell anywhere in this
 * manager, and no PATH lookup either. Every child is exec'd by
 * absolute path with a fixed, minimal environment, so a hostile
 * PATH (or a metacharacter in an argument, which is only ever a
 * single argv element here) cannot redirect a privileged helper.
 * Bare names are mapped to their one supported absolute location;
 * anything else is refused. */
static int rose_exec_sanitized(char *const argv[])
{
	static char *const child_env[] = {
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C",
		NULL
	};
	const char *path = argv[0];
	const char *candidates[3] = { NULL, NULL, NULL };
	int i;

	if (strcmp(path, "tc") == 0 || strcmp(path, "/usr/sbin/tc") == 0 ||
	    strcmp(path, "/sbin/tc") == 0) {
		candidates[0] = "/usr/sbin/tc";
		candidates[1] = "/sbin/tc";
	} else if (strcmp(path, "ip") == 0 ||
		   strcmp(path, "/usr/sbin/ip") == 0 ||
		   strcmp(path, "/sbin/ip") == 0) {
		candidates[0] = "/usr/sbin/ip";
		candidates[1] = "/sbin/ip";
	} else if (strcmp(path, "wg") == 0 ||
		   strcmp(path, "/usr/bin/wg") == 0) {
		candidates[0] = "/usr/bin/wg";
	} else if (strcmp(path, "curl") == 0 ||
		   strcmp(path, "/usr/bin/curl") == 0) {
		candidates[0] = "/usr/bin/curl";
	} else {
		return -1;
	}
	for (i = 0; i < 2 && candidates[i]; i++) {
		if (access(candidates[i], X_OK) == 0)
			return execve(candidates[i], argv, child_env);
	}
	errno = ENOENT;
	return -1;
}

/* Resolve all components without symlinks, including the parent of a new directory. */
enum dir_policy { PRIVATE_DIR, PIN_DIR, STATE_DIR };

static int open_rose_dir_at(int parent, const char *path, enum dir_policy policy)
{
	struct open_how how = {
		.flags = O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC,
		.resolve = RESOLVE_NO_SYMLINKS,
	};
	struct stat st;
	int fd = syscall(SYS_openat2, parent, path, &how, sizeof(how));
	int err;

	if (fd < 0)
		return -1;
	if (fstat(fd, &st) != 0)
		goto fail;
	if (policy == STATE_DIR) {
		if (st.st_uid == geteuid() && !(st.st_mode & 0022))
			return fd;
		errno = EPERM;
		goto fail;
	}
	if (st.st_uid != 0 || st.st_gid != 0) {
		errno = EPERM;
		goto fail;
	}
	if ((st.st_mode & 07777) != 0700) {
		if (policy != PIN_DIR) {
			errno = EPERM;
			goto fail;
		}
		if (fchmod(fd, 0700) != 0 || fstat(fd, &st) != 0)
			goto fail;
		if ((st.st_mode & 07777) != 0700) {
			errno = EPERM;
			goto fail;
		}
	}
	return fd;
fail:
	err = errno;
	close(fd);
	errno = err;
	return -1;
}

static int ensure_pin_dir_private(const char *pin_dir)
{
	char *path = strdup(pin_dir), *name;
	struct open_how how = {
		.flags = O_DIRECTORY | O_CLOEXEC | O_PATH,
		.resolve = RESOLVE_NO_SYMLINKS,
	};
	struct stat st;
	int parent = -1, fd = -1, err;

	if (!path)
		return -1;
	size_t len = strlen(path);
	while (len && path[len - 1] == '/')
		path[--len] = '\0';
	name = strrchr(path, '/');
	if (name)
		*name++ = '\0';
	else
		name = path;
	if (!*name || !strcmp(name, ".") || !strcmp(name, "..")) {
		errno = EINVAL;
		goto done;
	}
	parent = syscall(SYS_openat2, AT_FDCWD,
			 name == path ? "." : (*path ? path : "/"), &how, sizeof(how));
	if (parent < 0 || fstat(parent, &st) != 0)
		goto done;
	if (st.st_uid != 0 || ((st.st_mode & 0022) && !(st.st_mode & S_ISVTX))) {
		errno = EPERM;
		goto done;
	}
	if (mkdirat(parent, name, 0700) != 0 && errno != EEXIST)
		goto done;
	fd = open_rose_dir_at(parent, name, PIN_DIR);
done:
	err = errno;
	if (parent >= 0)
		close(parent);
	free(path);
	if (fd < 0) {
		fprintf(stderr, "rose_manager: unsafe or inaccessible pin directory %s: %s\n",
			pin_dir, strerror(err));
		errno = err;
		return -1;
	}
	close(fd);
	return 0;
}

/* Capability posture (checker F-2; Phase 4 capability batch): the
 * manager sets NoNewPrivileges and logs the effective capability set
 * at the load/apply/rotate entry points. The F-2 design bound was
 * CAP_BPF + CAP_NET_ADMIN only, but the Phase 4 capability probes
 * measured this kernel (6.18) refusing the egress load without
 * CAP_SYS_ADMIN (verifier: pointer arithmetic prohibited for
 * !root), and watch's attach-state query and detach likewise only
 * take effect with CAP_SYS_ADMIN present. The packaged posture is
 * therefore per-phase (distro README, capability table): the
 * privileged phases (bpffs mount, load-attach, detach) run with
 * CAP_SYS_ADMIN+CAP_NET_ADMIN+CAP_BPF, watch with CAP_SYS_ADMIN
 * alone, cohere with CAP_NET_ADMIN alone, and the remaining phases
 * with no capabilities at all. CAP_SYS_ADMIN in this log line is
 * therefore not, by itself, excess privilege: at the load path it
 * is the measured requirement. */
static void capability_posture(void)
{
	FILE *f = fopen("/proc/self/status", "r");
	char line[256];
	unsigned long long cap = 0;

	if (f) {
		while (fgets(line, sizeof(line), f))
			if (sscanf(line, "CapEff: %llx", &cap) == 1)
				break;
		fclose(f);
	}
	prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
	printf("caps: CAP_BPF=%d CAP_NET_ADMIN=%d CAP_SYS_ADMIN=%d "
	       "CAP_PERFMON=%d NoNewPrivileges=set%s\n",
	       !!(cap & (1ULL << 39)), !!(cap & (1ULL << 12)),
	       !!(cap & (1ULL << 21)), !!(cap & (1ULL << 38)),
	       (cap & (1ULL << 21)) ?
		       " (CAP_SYS_ADMIN present: required by this "
		       "kernel's verifier for the load path; the "
		       "packaged posture is per-phase)" : "");
}

/* Enumerate TCX egress programs on an interface via BPF_PROG_QUERY.
 * Returns 0 on success; prog_ids filled up to cap entries; revision is
 * the attach point's current revision for expected_revision guarding. */
static int tcx_query_progs(int ifindex, uint32_t *prog_ids, uint32_t cap,
			   uint32_t *out_count, uint64_t *out_revision)
{
	union bpf_attr attr;
	int rc;

	memset(&attr, 0, sizeof(attr));
	attr.query.target_ifindex = (uint32_t)ifindex;
	attr.query.attach_type = BPF_TCX_EGRESS;
	attr.query.prog_cnt = cap;
	attr.query.prog_ids = (uint64_t)(uintptr_t)prog_ids;
	rc = (int)syscall(__NR_bpf, BPF_PROG_QUERY, &attr, sizeof(attr));
	if (rc != 0)
		return -errno;
	if (out_count)
		*out_count = attr.query.prog_cnt;
	if (out_revision)
		*out_revision = attr.query.revision;
	return 0;
}

static int prog_info_by_id(uint32_t prog_id, struct bpf_prog_info *info)
{
	__u32 len = sizeof(*info);
	int fd, rc;

	fd = bpf_prog_get_fd_by_id(prog_id);
	if (fd < 0)
		return -1;
	memset(info, 0, sizeof(*info));
	rc = bpf_obj_get_info_by_fd(fd, info, &len);
	close(fd);
	return rc;
}

/* Context guard (B128): UID, boot identity, network namespace. */
static int context_guard(void)
{
	char boot_id[64] = "?";
	struct stat st;
	FILE *f;

	if (geteuid() != 0) {
		fprintf(stderr, "rose_manager: must run as root (UID 0)\n");
		return -1;
	}
	f = fopen("/proc/sys/kernel/random/boot_id", "r");
	if (f) {
		if (fgets(boot_id, sizeof(boot_id), f))
			boot_id[strcspn(boot_id, "\n")] = '\0';
		fclose(f);
	}
	if (stat("/proc/self/ns/net", &st) == 0)
		printf("context: uid=0 boot_id=%s netns_ino=%lu\n", boot_id,
		       (unsigned long)st.st_ino);
	else
		printf("context: uid=0 boot_id=%s netns_ino=?\n", boot_id);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Bundle validation (plan section 7: every field range-validated)     */
/* ------------------------------------------------------------------ */

static int validate_bundle(const struct rose_bundle *b, char *err,
			   size_t err_len)
{
	int i, digest_zero = 1;

	if (b->magic != ROSE_MAGIC) {
		snprintf(err, err_len, "bad magic 0x%08x", b->magic);
		return -1;
	}
	/* Exact ABI acceptance (checker F-9): an unrecognized magic or
	 * abi_version means NO bundle. There is no field-defaulting
	 * across versions anywhere in this toolchain. */
	if (b->abi_version != ROSE_ABI_VERSION) {
		snprintf(err, err_len, "abi_version %u, expected %u",
			 b->abi_version, ROSE_ABI_VERSION);
		return -1;
	}
	if (!(b->flags & ROSE_BUNDLE_F_VALID)) {
		snprintf(err, err_len, "VALID flag not set");
		return -1;
	}
	if (b->flags & ~ROSE_BUNDLE_F_VALID) {
		snprintf(err, err_len, "unknown bundle flags 0x%x", b->flags);
		return -1;
	}
	if (b->enable_flags & ~0xFu) {
		snprintf(err, err_len, "unknown enable_flags bits 0x%x",
			 b->enable_flags);
		return -1;
	}
	/* the digest binds the bundle to its source profile in the
	 * state file; an all-zero digest binds to nothing. Refuse it. */
	for (i = 0; i < 16; i++)
		if (b->profile_digest[i] != 0)
			digest_zero = 0;
	if (digest_zero) {
		snprintf(err, err_len, "profile_digest is all zero");
		return -1;
	}
	/* reserved and not-yet-implemented fields must be zero /
	 * KEEP. Anything else is a bundle asking for behaviour this
	 * build does not have; refuse rather than silently ignore. */
	if (b->reserved0 != 0 || b->reserved1 != 0 || b->dscp_v4 != 0) {
		snprintf(err, err_len,
			 "reserved fields nonzero (reserved0=%u reserved1=%u "
			 "dscp=%u)", b->reserved0, b->reserved1,
			 b->dscp_v4);
		return -1;
	}
	/* Policies are accepted only in combinations this build
	 * implements completely; anything else is refused rather than
	 * silently half-applied. Phase 2 adds the DF + IP-ID atomic
	 * pair (the two fields move together or not at all) and the
	 * TS offset policy (paired at attach time by the ingress
	 * program; see attach_ts_ingress). */
	if (b->sack_policy != ROSE_SACK_AS_TEMPLATE ||
	    b->ecn_policy != ROSE_ECN_KEEP) {
		snprintf(err, err_len,
			 "unimplemented policy requested (sack=%u ecn=%u)",
			 b->sack_policy, b->ecn_policy);
		return -1;
	}
	if (!((b->df_policy == ROSE_DF_KEEP &&
	       b->ipid_policy == ROSE_IPID_KEEP) ||
	      (b->df_policy == ROSE_DF_SET &&
	       b->ipid_policy == ROSE_IPID_ZERO_WHEN_DF))) {
		snprintf(err, err_len,
			 "df/ipid policies are not the atomic pair "
			 "(df=%u ipid=%u); the pair moves together or "
			 "not at all", b->df_policy, b->ipid_policy);
		return -1;
	}
	if (b->ts_policy == ROSE_TS_KEEP) {
		if (b->ts_offset != 0) {
			snprintf(err, err_len,
				 "ts_offset=%d nonzero under ROSE_TS_KEEP",
				 b->ts_offset);
			return -1;
		}
	} else if (b->ts_policy == ROSE_TS_OFFSET) {
		if (b->ts_offset == 0) {
			snprintf(err, err_len,
				 "ROSE_TS_OFFSET with a zero offset is "
				 "KEEP wearing a costume; refused");
			return -1;
		}
		if ((b->enable_flags & ROSE_EN_SYN_TEMPLATE) &&
		    b->ts_off == ROSE_OFF_NONE) {
			snprintf(err, err_len,
				 "ROSE_TS_OFFSET but the template carries "
				 "no timestamp option to offset");
			return -1;
		}
	} else {
		snprintf(err, err_len, "unknown ts_policy %u", b->ts_policy);
		return -1;
	}
	/* Population floor for TTL (plan section 0b, A13): ordinary
	 * end-device initial TTLs in the wild are 32/64/128 (and 255
	 * only from network infrastructure: routing protocols, SLA
	 * probes, ND). 255 is the one value the goal statement names
	 * as MORE distinctive than a native value, so it is refused
	 * outright, not merely warned about. Same for hop limit:
	 * 255 is Neighbor Discovery's required value, not a client's. */
	if ((b->enable_flags & ROSE_EN_TTL) &&
	    (b->ttl_v4 == 0 || b->ttl_v4 == 255)) {
		snprintf(err, err_len,
			 "ttl_v4 %u refused (0 invalid, 255 infrastructure)",
			 b->ttl_v4);
		return -1;
	}
	if ((b->enable_flags & ROSE_EN_HOP_LIMIT) &&
	    (b->hop_limit_v6 == 0 || b->hop_limit_v6 == 255)) {
		snprintf(err, err_len,
			 "hop_limit_v6 %u refused (0 invalid, 255 is ND)",
			 b->hop_limit_v6);
		return -1;
	}
	if ((b->enable_flags & ROSE_EN_WINDOW) && b->tcp_window == 0) {
		snprintf(err, err_len, "tcp_window 0 refused (would advertise "
			 "a closed window on every SYN)");
		return -1;
	}
	if (b->wscale > 14) {
		snprintf(err, err_len, "wscale %u > 14", b->wscale);
		return -1;
	}
	if (b->enable_flags & ROSE_EN_SYN_TEMPLATE) {
		__u32 len = b->opt_template_len;
		__u32 pos = 0;
		int found_mss = -1, found_ws = -1, found_ts = -1;

		if (len == 0 || len > ROSE_OPT_TEMPLATE_MAX || (len & 3)) {
			snprintf(err, err_len,
				 "opt_template_len %u invalid", len);
			return -1;
		}
		if (b->mss_v4 < 1 || b->mss_v4 > 1460 ||
		    b->mss_v6 < 1 || b->mss_v6 > 1460) {
			snprintf(err, err_len, "mss out of range (v4=%u v6=%u)",
				 b->mss_v4, b->mss_v6);
			return -1;
		}
		/* WALK the template. Every option must parse, kinds
		 * are allow-listed to the ordinary SYN set
		 * {EOL, NOP, MSS, WS, SACK-permitted, TS}, and the
		 * recorded value offsets must agree with the walk
		 * exactly (present in walk iff offset recorded). */
		while (pos < len) {
			__u8 kind = b->opt_template[pos];
			__u8 olen;

			if (kind == 0) { /* EOL: rest must be zero padding */
				__u32 r;

				for (r = pos + 1; r < len; r++)
					if (b->opt_template[r] != 0) {
						snprintf(err, err_len,
							 "nonzero byte after EOL at %u",
							 r);
						return -1;
					}
				pos = len;
				break;
			}
			if (kind == 1) { /* NOP */
				pos += 1;
				continue;
			}
			if (kind != 2 && kind != 3 && kind != 4 && kind != 8) {
				snprintf(err, err_len,
					 "template kind %u at %u not in allow-list "
					 "{MSS,WS,SACK,TS}", kind, pos);
				return -1;
			}
			if (pos + 2 > len) {
				snprintf(err, err_len,
					 "truncated option at %u", pos);
				return -1;
			}
			olen = b->opt_template[pos + 1];
			if (olen < 2 || pos + olen > len) {
				snprintf(err, err_len,
					 "option at %u has bad length %u",
					 pos, olen);
				return -1;
			}
			if (kind == 2) {
				if (olen != 4 || found_mss >= 0)
					goto tmpl_bad;
				found_mss = (int)pos;
			} else if (kind == 3) {
				if (olen != 3 || found_ws >= 0)
					goto tmpl_bad;
				found_ws = (int)pos;
			} else if (kind == 4) {
				if (olen != 2)
					goto tmpl_bad;
			} else if (kind == 8) {
				if (olen != 10 || found_ts >= 0)
					goto tmpl_bad;
				found_ts = (int)pos;
			}
			pos += olen;
			continue;
		tmpl_bad:
			snprintf(err, err_len,
				 "template option kind %u at %u malformed or "
				 "duplicated", kind, pos);
			return -1;
		}
		if ((found_mss < 0) != (b->mss_off == ROSE_OFF_NONE) ||
		    (found_mss >= 0 && (__u32)found_mss != b->mss_off) ||
		    (found_ws < 0) != (b->ws_off == ROSE_OFF_NONE) ||
		    (found_ws >= 0 && (__u32)found_ws != b->ws_off) ||
		    (found_ts < 0) != (b->ts_off == ROSE_OFF_NONE) ||
		    (found_ts >= 0 && (__u32)found_ts != b->ts_off)) {
			snprintf(err, err_len,
				 "recorded offsets disagree with template walk "
				 "(walk mss=%d ws=%d ts=%d; recorded %u/%u/%u)",
				 found_mss, found_ws, found_ts, b->mss_off,
				 b->ws_off, b->ts_off);
			return -1;
		}
		/* Bytes past opt_template_len must be zero: a bundle with
		 * hidden payload in the unused template area is not the
		 * bundle the digest describes. */
		for (i = (int)len; i < ROSE_OPT_TEMPLATE_MAX; i++)
			if (b->opt_template[i] != 0) {
				snprintf(err, err_len,
					 "nonzero byte past opt_template_len at %d",
					 i);
				return -1;
			}
	}
	return 0;
}

static int load_bundle_file(const char *path, struct rose_bundle *out)
{
	size_t len;
	uint8_t *raw = read_file(path, sizeof(*out), &len);
	char err[128];

	if (!raw) {
		fprintf(stderr, "rose_manager: cannot read bundle %s: %s\n",
			path, strerror(errno));
		return -1;
	}
	if (len != sizeof(struct rose_bundle)) {
		fprintf(stderr,
			"rose_manager: bundle %s is %zu bytes, ABI size is %zu\n",
			path, len, sizeof(struct rose_bundle));
		free(raw);
		return -1;
	}
	memcpy(out, raw, len);
	free(raw);
	if (validate_bundle(out, err, sizeof(err)) != 0) {
		fprintf(stderr, "rose_manager: bundle rejected: %s\n", err);
		return -1;
	}
	return 0;
}

static void print_bundle_summary(const char *prefix,
				 const struct rose_bundle *b)
{
	char digest_hex[33];

	hex_encode(b->profile_digest, 16, digest_hex);
	printf("%s: profile_id=%u revision=%u epoch=%llu digest=%s "
	       "ttl=%u hop=%u "
	       "window=%u mss=%u/%u wscale=%u tmpl_len=%u enable=0x%x\n",
	       prefix, b->profile_id, b->profile_revision,
	       (unsigned long long)b->profile_epoch, digest_hex,
	       b->ttl_v4, b->hop_limit_v6, b->tcp_window, b->mss_v4,
	       b->mss_v6, b->wscale, b->opt_template_len, b->enable_flags);
}

/* ------------------------------------------------------------------ */
/* Map identity + verified write                                       */
/* ------------------------------------------------------------------ */

static int verify_bundle_map_abi(int map_fd, uint32_t *out_map_id)
{
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);

	if (bpf_obj_get_info_by_fd(map_fd, &info, &len) != 0) {
		fprintf(stderr, "rose_manager: map info query failed: %s\n",
			strerror(errno));
		return -1;
	}
	if (info.type != BPF_MAP_TYPE_ARRAY || info.key_size != 4 ||
	    info.value_size != ROSE_BUNDLE_SIZE ||
	    info.max_entries != ROSE_GENERATIONS) {
		fprintf(stderr,
			"rose_manager: map ABI mismatch: type=%u key=%u value=%u max=%u "
			"(expected ARRAY key=4 value=%u max=%u)\n",
			info.type, info.key_size, info.value_size,
			info.max_entries, ROSE_BUNDLE_SIZE,
			ROSE_GENERATIONS);
		return -1;
	}
	if (out_map_id)
		*out_map_id = info.id;
	return 0;
}

/* Verify the FULL identity binding (B129, adversary A18): the program
 * must be SCHED_CLS, carry the expected tag, and its referenced-map
 * set must EQUAL the expected set exactly (every expected map present,
 * no extras). The map-ID array is sized from a first count query; a
 * program referencing more maps than the hard cap fails loudly
 * instead of being silently truncated (the old code capped at 16). */
#define ROSE_MAX_PROG_MAPS 64
static int verify_prog_binding_mode(uint32_t prog_id,
				    const uint8_t *prog_tag,
				    const uint32_t *expect_map_ids,
				    int n_expect, int exact_set)
{
	struct bpf_prog_info info = {};
	uint32_t *map_ids = NULL;
	__u32 len = sizeof(info);
	int fd, i, j, rc = -1;

	fd = bpf_prog_get_fd_by_id(prog_id);
	if (fd < 0) {
		fprintf(stderr, "rose_manager: cannot open prog id %u: %s\n",
			prog_id, strerror(errno));
		return -1;
	}
	memset(&info, 0, sizeof(info));
	info.nr_map_ids = 0;
	info.map_ids = 0;
	if (bpf_obj_get_info_by_fd(fd, &info, &len) != 0) {
		fprintf(stderr, "rose_manager: prog info query failed: %s\n",
			strerror(errno));
		goto out;
	}
	if (info.nr_map_ids > ROSE_MAX_PROG_MAPS) {
		fprintf(stderr,
			"rose_manager: prog %u references %u maps (> cap %d); "
			"failing loudly rather than truncating the set\n",
			prog_id, info.nr_map_ids, ROSE_MAX_PROG_MAPS);
		goto out;
	}
	map_ids = calloc(info.nr_map_ids ? info.nr_map_ids : 1,
			 sizeof(uint32_t));
	if (!map_ids)
		goto out;
	memset(&info, 0, sizeof(info));
	info.nr_map_ids = ROSE_MAX_PROG_MAPS;
	info.map_ids = (uint64_t)(uintptr_t)map_ids;
	len = sizeof(info);
	if (bpf_obj_get_info_by_fd(fd, &info, &len) != 0) {
		fprintf(stderr,
			"rose_manager: prog info (maps) query failed: %s\n",
			strerror(errno));
		goto out;
	}
	if (info.type != BPF_PROG_TYPE_SCHED_CLS) {
		fprintf(stderr, "rose_manager: prog %u type %u is not SCHED_CLS\n",
			prog_id, info.type);
		goto out;
	}
	if (prog_tag && memcmp(info.tag, prog_tag, 8) != 0) {
		fprintf(stderr, "rose_manager: prog %u tag mismatch\n",
			prog_id);
		goto out;
	}
	if (exact_set && (int)info.nr_map_ids != n_expect) {
		fprintf(stderr,
			"rose_manager: prog %u references %u maps, expected "
			"exactly %d (full-set binding)\n",
			prog_id, info.nr_map_ids, n_expect);
		goto out;
	}
	if (!exact_set && (int)info.nr_map_ids < n_expect) {
		fprintf(stderr,
			"rose_manager: prog %u references %u maps, fewer "
			"than the %d surviving pins to verify (subset "
			"binding)\n", prog_id, info.nr_map_ids, n_expect);
		goto out;
	}
	for (i = 0; i < n_expect; i++) {
		int found = 0;

		for (j = 0; j < (int)info.nr_map_ids; j++)
			if (map_ids[j] == expect_map_ids[i])
				found = 1;
		if (!found) {
			fprintf(stderr,
				"rose_manager: expected map %u not referenced "
				"by prog %u\n", expect_map_ids[i], prog_id);
			goto out;
		}
	}
	rc = 0;
out:
	free(map_ids);
	close(fd);
	return rc;
}

static int verify_prog_binding(uint32_t prog_id, const uint8_t *prog_tag,
			       const uint32_t *expect_map_ids, int n_expect)
{
	return verify_prog_binding_mode(prog_id, prog_tag, expect_map_ids,
					n_expect, 1);
}

/* partial-coverage variant for emergency detach. The program must
 * carry the expected tag and REFERENCE every surviving pinned map; a
 * single missing pin is not silently treated as verified, it is simply
 * absent from the expected subset and is named by the caller in the
 * journal. Extra referenced maps are expected here: the missing pin's
 * map is one of them. */
static int verify_prog_binding_partial(uint32_t prog_id,
				       const uint8_t *prog_tag,
				       const uint32_t *expect_map_ids,
				       int n_expect)
{
	return verify_prog_binding_mode(prog_id, prog_tag, expect_map_ids,
					n_expect, 0);
}

/* Write with readback verification. Returns 0 ok, -1 error, -2 UNCERTAIN. */
static int write_bundle_verified(int map_fd, __u32 key,
				 const struct rose_bundle *b)
{
	struct rose_bundle readback;

	if (bpf_map_update_elem(map_fd, &key, b, BPF_ANY) != 0) {
		fprintf(stderr, "rose_manager: map update failed: %s\n",
			strerror(errno));
		return -1;
	}
	memset(&readback, 0, sizeof(readback));
	if (bpf_map_lookup_elem(map_fd, &key, &readback) != 0) {
		fprintf(stderr,
			"UNCERTAIN: bundle written but readback failed: %s. "
			"No retry attempted (uncertainty latch).\n",
			strerror(errno));
		/* journal the UNCERTAIN outcome and persist the
		 * latch BEFORE exiting; later mutating commands refuse
		 * until an operator clears it explicitly. */
		journal_log("UNCERTAIN: readback failed after write "
			    "(profile_id=%u revision=%u)",
			    b->profile_id, b->profile_revision);
		latch_set("readback failed after bundle write");
		return -2;
	}
#ifdef ROSE_FAULT_INJECT_READBACK
	/* TEST-ONLY BUILD (make fault-manager): when the environment
	 * variable ROSE_FAULT_READBACK is set, corrupt the readback
	 * copy so the memcmp below fails and the REAL latch path
	 * executes. Checker pass 4 recorded that the latch's trigger
	 * branch was the one piece of A25 verified at source level
	 * only, because a genuine readback failure cannot be induced
	 * from outside the manager; this hook retires that limitation.
	 * The production binary is never built with this define. */
	if (getenv("ROSE_FAULT_READBACK")) {
		fprintf(stderr, "rose_manager: FAULT INJECTION "
			"(test build): corrupting readback copy\n");
		readback.profile_digest[0] ^= 0xFF;
	}
#endif
	if (memcmp(&readback, b, sizeof(*b)) != 0) {
		fprintf(stderr,
			"UNCERTAIN: bundle readback mismatch (profile_id=%u "
			"revision=%u read back). No retry, no rollback "
			"(uncertainty latch).\n",
			readback.profile_id, readback.profile_revision);
		journal_log("UNCERTAIN: readback mismatch after write "
			    "(wanted profile_id=%u revision=%u, read %u/%u)",
			    b->profile_id, b->profile_revision,
			    readback.profile_id, readback.profile_revision);
		latch_set("readback mismatch after bundle write");
		return -2;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Object provenance: SHA-256 vs build manifest                        */
/* ------------------------------------------------------------------ */

/* Read obj_path's bytes ONCE, verify their SHA-256 against the
 * build manifest (<obj_path>.sha256), and on success return the
 * buffer (caller frees; its length lands in *len_out). The load
 * sites open the object from THIS buffer (bpf_object__open_mem),
 * never by path, so the bytes hashed are the bytes libbpf parses:
 * the path is not re-read between check and load, and the
 * check-to-load race the A12/A45 manifest check used to carry is
 * closed in userspace. libbpf copies
 * the buffer at open (verified empirically on this tree's libbpf
 * 1.5: platform/signexp), so the caller may free it as soon as
 * the object is open. Kernel-enforced signed BPF is the stronger
 * form; on this platform it is toolchain-blocked, not
 * kernel-blocked (platform/signexp carries the finding and its
 * evidence). The manifest remains a build-provenance check, not
 * a signature: an attacker who can replace the object AND its
 * manifest together is outside this check's claim, as recorded
 * since A45. */
static uint8_t *read_verified_object(const char *obj_path, size_t *len_out)
{
	char manifest_path[1024];
	uint8_t *obj;
	uint8_t digest[32];
	char digest_hex[65];
	size_t obj_len, man_len;
	uint8_t *man;
	int i;

	snprintf(manifest_path, sizeof(manifest_path), "%s.sha256", obj_path);
	/* Release objects are well below this limit, including debug BTF. */
	obj = read_file(obj_path, 16U * 1024U * 1024U, &obj_len);
	if (!obj) {
		fprintf(stderr, "rose_manager: cannot read object %s\n",
			obj_path);
		return NULL;
	}
	rose_sha256(obj, obj_len, digest);
	hex_encode(digest, 32, digest_hex);

	man = read_file(manifest_path, 4096, &man_len);
	if (!man) {
		fprintf(stderr,
			"rose_manager: no build manifest %s; refusing to load "
			"an unverified object\n", manifest_path);
		free(obj);
		return NULL;
	}
	/* Manifest holds the hex digest, possibly with trailing space/newline. */
	for (i = 0; i < 64; i++) {
		if ((size_t)i >= man_len || man[i] != (uint8_t)digest_hex[i]) {
			fprintf(stderr,
				"rose_manager: object hash mismatch: computed %s, "
				"manifest differs. Refusing to load.\n",
				digest_hex);
			free(man);
			free(obj);
			return NULL;
		}
	}
	free(man);
	printf("object_hash: sha256 %s verified against manifest\n",
	       digest_hex);
	*len_out = obj_len;
	return obj;
}

static int map_id_of(int map_fd, uint32_t *out_id)
{
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);

	if (bpf_obj_get_info_by_fd(map_fd, &info, &len) != 0)
		return -1;
	*out_id = info.id;
	return 0;
}

/* Pin inspection (A5, B120 preservation): before replacing a pin at
 * one of our paths, prove what is already there. Returns 1 if an
 * existing pin is OURS (a BPF map with the expected name; safe to
 * replace), 0 if nothing exists, -1 to REFUSE (foreign object, wrong
 * permissions, or not a map at all). The old code blind-unlinked,
 * which is foreign-pin destruction. */
static int inspect_existing_pin(const char *path, const char *expect_name)
{
	struct bpf_map_info info = {};
	__u32 len = sizeof(info);
	struct stat st;
	int fd;

	if (lstat(path, &st) != 0)
		return errno == ENOENT ? 0 : -1;
	if (S_ISLNK(st.st_mode) || (st.st_mode & 077) != 0 || st.st_uid != 0) {
		fprintf(stderr,
			"rose_manager: existing pin %s has unsafe perms "
			"(mode %o uid %d); refusing\n",
			path, st.st_mode & 0777, (int)st.st_uid);
		return -1;
	}
	fd = bpf_obj_get(path);
	if (fd < 0) {
		fprintf(stderr,
			"rose_manager: existing pin %s is not an openable "
			"BPF object; refusing to destroy it\n", path);
		return -1;
	}
	/* BPF object names are capped at BPF_OBJ_NAME_LEN (16)
	 * including the NUL, so the kernel stores a 16-char map
	 * name truncated to 15: rose_scratch_map comes back as
	 * rose_scratch_ma. Compare against the name AS THE KERNEL
	 * STORES IT (the expected name truncated the same way);
	 * a plain strcmp refused every re-attach over our own
	 * pins as a foreign pin (found by the A41 watch staging:
	 * detach leaves the pins, the next load-attach died here).
	 * The check still refuses any name differing in the
	 * stored form, and load-attach separately verifies the
	 * full referenced-map set of the verified program before
	 * any of these maps is used. */
	{
		char expect_stored[16];

		snprintf(expect_stored, sizeof(expect_stored), "%s",
			 expect_name);
		if (bpf_obj_get_info_by_fd(fd, &info, &len) != 0 ||
		    strcmp(info.name, expect_stored) != 0) {
			fprintf(stderr,
				"rose_manager: existing pin %s is map '%s', "
				"expected '%s'; refusing (foreign pin)\n",
				path, info.name, expect_name);
			close(fd);
			return -1;
		}
	}
	close(fd);
	return 1;
}

/* Pin one map with inspection first. 0 ok, -1 refuse/fail. */
static int pin_map_inspected(struct bpf_map *map, const char *pin_dir,
			     const char *name)
{
	char pin_path[1024];

	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir, name);
	if (inspect_existing_pin(pin_path, name) < 0)
		return -1;
	unlink(pin_path);
	if (bpf_map__pin(map, pin_path) != 0) {
		fprintf(stderr, "rose_manager: pin %s failed: %s\n", name,
			strerror(errno));
		return -1;
	}
	chmod(pin_path, 0600);
	return 0;
}

/* ------------------------------------------------------------------ */
/* Recorded native initials (traceroute reconciliation, R2)            */
/*                                                                     */
/* The membership test in the egress program needs the host's          */
/* native initial TTL / hop limit: the value the stack stamps on       */
/* packets whose socket did not choose one. It is a measured           */
/* host fact, recorded once at load-attach, published to the           */
/* kernel in the per-attach config map, and mirrored in the            */
/* attach state. It is never rotated and never part of a bundle        */
/* or a digest (design doc section 4.4, rule R4).                      */
/* ------------------------------------------------------------------ */

static int read_sysctl_long(const char *path, long *out);

/* The coherence marker: the v4 default TTL of the last successful
 * coherence application, or -1 when no marker exists. This is
 * what lets a measurement distinguish the genuine default from
 * the Rose coherence stamp (C-A4). */
static int marker_applied_ttl_v4(void)
{
	int fd = open_regular_file(marker_path, O_RDONLY);
	struct stat meta;
	if (fd < 0) return -1;
	FILE *f = !fstat(fd, &meta) && meta.st_size <= 4096 ? fdopen(fd, "r") : NULL;
	if (!f) close(fd);
	char line[128];
	int v = -1;

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		int t;

		if (sscanf(line, "applied_ttl_v4=%d", &t) == 1)
			v = t;
	}
	fclose(f);
	return v;
}

/* Read the per-attach config from its pin: the C-A3 recovery
 * source. Detach leaves the pins, so the recorded native
 * survives state loss as long as the pins do. Returns 0 and
 * fills *cfg when a valid config is pinned. */
static int read_cfg_pin(const char *pin_dir, struct rose_attach_cfg *cfg)
{
	char pin_path[1024];
	__u32 key = 0;
	int fd, rc = -1;

	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_CFG_MAP_NAME);
	fd = bpf_obj_get(pin_path);
	if (fd < 0)
		return -1;
	if (bpf_map_lookup_elem(fd, &key, cfg) == 0 &&
	    (cfg->flags & ROSE_CFG_F_VALID))
		rc = 0;
	close(fd);
	return rc;
}

/* The recorded native initials, wherever they survive: attach
 * state first, then the per-attach config pin. Either value may
 * come back -1 (unrecorded). Returns the source name, or NULL
 * when nothing is recorded anywhere. Read-only callers (status,
 * watch) use this; the values never leave the box (A48/A65:
 * the watch artifact carries the drift CLASS, never the native
 * value). */
static const char *read_recorded_native(const char *pin_dir,
					int *v4, int *v6)
{
	struct rose_state st;
	struct rose_attach_cfg cfg;
	const char *s4 = NULL, *s6 = NULL;
	int have_cfg;

	*v4 = -1;
	*v6 = -1;
	state_load(&st);
	have_cfg = read_cfg_pin(pin_dir, &cfg) == 0;
	/* ONE resolver semantics, per family, in the same
	 * source order resolve_native_initials uses (state, then
	 * the attach config). This reader used to resolve
	 * all-or-nothing (state only when BOTH families were
	 * recorded there, else the cfg for both), so a split
	 * recording (v4 in state, v6 only in cfg) read the v4
	 * from cfg too: status and the watch drift classification
	 * reasoned about values the data path never used. The
	 * returned label names the source per the pair: a single
	 * source when both families agree, "state+attach-config"
	 * for a split. */
	if (st.present && st.native_v4 >= 0) {
		*v4 = st.native_v4;
		s4 = "state";
	} else if (have_cfg) {
		*v4 = cfg.native_v4;
		s4 = "attach-config";
	}
	if (st.present && st.native_v6 >= 0) {
		*v6 = st.native_v6;
		s6 = "state";
	} else if (have_cfg) {
		*v6 = cfg.native_v6;
		s6 = "attach-config";
	}
	if (!s4 && !s6)
		return NULL;
	if (s4 && s6)
		return strcmp(s4, s6) == 0 ? s4 : "state+attach-config";
	return s4 ? s4 : s6;
}

/* Measure the EFFECTIVE native initial hop limit (C-A2). The
 * per-device conf value is where a router-advertised (RA-
 * learned) hop limit lands, so it is read first, with the
 * conf/default and conf/all values as fallbacks. A per-route
 * hoplimit metric, when an operator has set one, is not
 * visible here: traffic on such a route classifies
 * socket-chosen (fail-safe: exempted and counted, never
 * flattened). The limitation is recorded in the design doc,
 * section 4.4. */
static int measure_native_v6(const char *iface, long *out)
{
	char path[256];

	snprintf(path, sizeof(path),
		 "/proc/sys/net/ipv6/conf/%s/hop_limit", iface);
	if (read_sysctl_long(path, out) == 0)
		return 0;
	if (read_sysctl_long("/proc/sys/net/ipv6/conf/default/hop_limit",
			     out) == 0)
		return 0;
	return read_sysctl_long("/proc/sys/net/ipv6/conf/all/hop_limit",
				out);
}

/* does the manager's OWN pinned bundle map carry the
 * value v as a generation's ttl_v4? This is the coherence-
 * poisoning guard recomputed from a protected source: the
 * bundles the manager itself applied, read back from the
 * kernel, instead of the coherence marker file, which is
 * the applier's unauthenticated claim about itself. Sets
 * *have_map when the bundle pin exists at all, and
 * *gen_out to the matching generation. */
static int pinned_bundle_ttl_match(const char *pin_dir, long v,
				   int *gen_out, int *have_map)
{
	char pin_path[1024];
	struct rose_bundle b;
	__u32 g;
	int fd;

	*have_map = 0;
	*gen_out = -1;
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_BUNDLE_MAP_NAME);
	fd = bpf_obj_get(pin_path);
	if (fd < 0)
		return 0;
	*have_map = 1;
	for (g = 0; g < ROSE_GENERATIONS; g++) {
		if (bpf_map_lookup_elem(fd, &g, &b) == 0 &&
		    b.magic == ROSE_MAGIC &&
		    b.abi_version == ROSE_ABI_VERSION &&
		    (b.flags & ROSE_BUNDLE_F_VALID) &&
		    (long)b.ttl_v4 == v) {
			*gen_out = (int)g;
			close(fd);
			return 1;
		}
	}
	close(fd);
	return 0;
}

/* Resolve the recorded native initials at load-attach (R2,
 * C-A3, C-A4). Per family, first source wins:
 *   1. attach state (a previous attach recorded them);
 *   2. the surviving per-attach config pin (state was lost;
 *      the C-A3 recovery order reads the native back from the
 *      attach config BEFORE anything refuses);
 *   3. an explicit operator declaration (--declare-native-*:
 *      the shipped image's build-constant path under C-A4,
 *      where the native is a build fact, not a measurement);
 *   4. a fresh measurement of the effective value, REFUSED
 *      for v4 when the coherence marker shows the live sysctl
 *      is the Rose coherence stamp (the C-A4 precondition:
 *      the measurement would record the bundle value as
 *      native, the section 4.4 ordering hazard).
 * Generation and rotate never resolve: they consume the
 * recorded value, and with none recorded their existing
 * state/identity gates refuse. A measured 255 is recorded
 * (it is what the stack claims) and surfaced as a status
 * anomaly; the re-read below is its sanity check.
 * Returns 0 and fills the outputs, or -1 with the refusal
 * printed and journaled. */
static int resolve_native_initials(const char *iface,
				   const char *pin_dir,
				   int decl_v4, int decl_v6,
				   int *out4, int *out6,
				   const char **src4, const char **src6)
{
	struct rose_state st;
	struct rose_attach_cfg cfg;
	int have_cfg;
	long v;

	state_load(&st);
	have_cfg = read_cfg_pin(pin_dir, &cfg) == 0;

	if (st.present && st.native_v4 >= 0) {
		*out4 = st.native_v4;
		*src4 = "state";
	} else if (have_cfg) {
		*out4 = cfg.native_v4;
		*src4 = "attach-config";
	} else if (decl_v4 >= 0) {
		*out4 = decl_v4;
		*src4 = "declared";
	} else {
		int applied;

		if (read_sysctl_long("/proc/sys/net/ipv4/ip_default_ttl",
				     &v) != 0 || v < 1 || v > 255) {
			fprintf(stderr,
				"rose_manager: cannot measure the "
				"native IPv4 initial TTL "
				"(/proc/sys/net/ipv4/ip_default_ttl); "
				"refusing to attach without a recorded "
				"native (R2)\n");
			return -1;
		}
		applied = marker_applied_ttl_v4();
		{
			int bgen = -1, have_bmap = 0;
			int bmatch = pinned_bundle_ttl_match(pin_dir, v,
							     &bgen,
							     &have_bmap);

			if (bmatch || (applied >= 0 &&
				       applied == (int)v && !have_bmap)) {
				fprintf(stderr,
					"rose_manager: refusing to record the "
					"native IPv4 initial: the live "
					"ip_default_ttl (%ld) equals a value "
					"coherence applied (%s), so a "
					"measurement would record the Rose "
					"coherence stamp as native (C-A4). "
					"Revert coherence and retry, or "
					"declare the native explicitly with "
					"--declare-native-v4.\n", v,
					bmatch ? "carried by the pinned "
					"bundle map, generation read back "
					"from the kernel (A69)" :
					"per the coherence marker, and no "
					"pinned bundle map survives to "
					"disambiguate");
				journal_log("refused load-attach: native "
					    "measurement poisoned by applied "
					    "coherence (live=%ld basis=%s, "
					    "C-A4)", v,
					    bmatch ? "bundle-map" :
					    "marker-no-pins");
				return -1;
			}
			if (applied >= 0 && applied == (int)v)
				journal_log("note: live ip_default_ttl "
					    "equals the coherence marker "
					    "value (%ld) but no pinned bundle "
					    "carries it; the marker is stale "
					    "relative to the protected "
					    "source and the measurement "
					    "proceeds (A69)", v);
		}
		if (v == 255) {
			long v2 = -1;

			if (read_sysctl_long(
				    "/proc/sys/net/ipv4/ip_default_ttl",
				    &v2) == 0 && v2 >= 1 && v2 <= 255)
				v = v2;
		}
		*out4 = (int)v;
		*src4 = "measured";
	}

	/* v6 takes the same source order. No marker gate exists
	 * for v6: coherence never stamps a default hop limit
	 * (the settings carry no such sysctl), so a v6
	 * measurement cannot be the Rose stamp. */
	if (st.present && st.native_v6 >= 0) {
		*out6 = st.native_v6;
		*src6 = "state";
	} else if (have_cfg) {
		*out6 = cfg.native_v6;
		*src6 = "attach-config";
	} else if (decl_v6 >= 0) {
		*out6 = decl_v6;
		*src6 = "declared";
	} else {
		if (measure_native_v6(iface, &v) != 0 ||
		    v < 1 || v > 255) {
			fprintf(stderr,
				"rose_manager: cannot measure the "
				"native IPv6 initial hop limit "
				"(/proc/sys/net/ipv6/conf/%s/"
				"hop_limit); refusing to attach "
				"without a recorded native (R2)\n",
				iface);
			return -1;
		}
		if (v == 255) {
			long v2 = -1;

			if (measure_native_v6(iface, &v2) == 0 &&
			    v2 >= 1 && v2 <= 255)
				v = v2;
		}
		*out6 = (int)v;
		*src6 = "measured";
	}
	return 0;
}

/* The current network namespace's inode. Watch
 * verdicts are computed from the caller's namespace (sysctls
 * and routes are per-netns), so the namespace is part of a
 * verdict's identity: recorded at load-attach, stamped into
 * every watch artifact, and compared on every poll. */
static unsigned long current_netns_ino(void)
{
	struct stat sb;

	if (stat("/proc/self/ns/net", &sb) != 0)
		return 0;
	return (unsigned long)sb.st_ino;
}

/* Record attach identity + bundle high-water mark after a successful
 * attach. Failure to save is a loud warning, not silent: without
 * state, later apply refuses to guess an identity. The provenance
 * pair is recorded against the same entry:
 * load-attach is not provenance-GATED (see provenance_gate), but
 * the founding bundle's origin is part of the record from the
 * start. */
static int record_attach_state(const struct bpf_prog_info *pinfo,
				const char *iface, const char *obj_path,
				const struct rose_bundle *bundle,
				int nat_v4, int nat_v6,
				const char *prov_mode,
				const char *prov_slice,
				int allow_regression)
{
	struct rose_state st;
	char err2[160];

	state_load(&st);
	if (nat_v4 >= 0)
		st.native_v4 = nat_v4;
	if (nat_v6 >= 0)
		st.native_v6 = nat_v6;
	st.prog_id = pinfo->id;
	memcpy(st.prog_tag, pinfo->tag, 8);
	st.has_tag = 1;
	read_boot_id(st.boot_id, sizeof(st.boot_id));
	st.netns_ino = current_netns_ino();
	snprintf(st.iface, sizeof(st.iface), "%s", iface);
	if (obj_path)
		snprintf(st.obj_path, sizeof(st.obj_path), "%s", obj_path);
	if (state_check_bundle(&st, bundle, allow_regression,
			       err2, sizeof(err2)) != 0) {
		/* the program is attached and verified,
		 * but the record of it cannot be made. That is
		 * UNCERTAIN, not a warning: latch and error, exactly
		 * as a failed save after apply or rotate does. */
		fprintf(stderr, "UNCERTAIN: state record refused "
			"after verified load-attach: %s. No retry "
			"(uncertainty latch).\n", err2);
		journal_log("UNCERTAIN: state record refused after "
			    "verified load-attach: %s", err2);
		latch_set("state record refused after verified "
			  "load-attach");
		return -1;
	}
	state_record_provenance(&st, bundle, prov_mode, prov_slice);
	if (state_save(&st) != 0) {
		fprintf(stderr, "UNCERTAIN: state save failed after "
			"verified load-attach (profile_id=%u "
			"revision=%u). No retry (uncertainty latch).\n",
			bundle->profile_id, bundle->profile_revision);
		journal_log("UNCERTAIN: state save failed after "
			    "verified load-attach (profile_id=%u "
			    "revision=%u)", bundle->profile_id,
			    bundle->profile_revision);
		latch_set("state save failed after verified "
			  "load-attach");
		return -1;
	}
	printf("state: recorded prog %u, profile %u rev %u "
	       "epoch %llu (%s)\n",
	       pinfo->id, bundle->profile_id,
	       bundle->profile_revision,
	       (unsigned long long)bundle->profile_epoch,
	       state_path);
	return 0;
}

/* Link-pin inspection: the TS pairing pin gets the same
 * inspect-before-replace treatment as map pins (the A5/A6
 * pattern). Prove the pinned link is OURS (a TCX link whose
 * program is the TS ingress program, in a root-only pin) before
 * replacing it. Returns 1 ours, 0 nothing there, -1 refuse. */
static int inspect_existing_link_pin(const char *path)
{
	struct bpf_link_info info = {};
	struct bpf_prog_info pinfo;
	__u32 len = sizeof(info);
	struct stat st;
	int fd;

	if (stat(path, &st) != 0)
		return 0;
	if ((st.st_mode & 077) != 0 || st.st_uid != 0) {
		fprintf(stderr,
			"rose_manager: existing link pin %s has unsafe "
			"perms (mode %o uid %d); refusing\n",
			path, st.st_mode & 0777, (int)st.st_uid);
		return -1;
	}
	fd = bpf_obj_get(path);
	if (fd < 0) {
		fprintf(stderr,
			"rose_manager: existing link pin %s is not an "
			"openable BPF object; refusing to destroy it\n",
			path);
		return -1;
	}
	if (bpf_obj_get_info_by_fd(fd, &info, &len) != 0 ||
	    info.type != BPF_LINK_TYPE_TCX ||
	    prog_info_by_id(info.prog_id, &pinfo) != 0 ||
	    strcmp(pinfo.name, ROSE_TS_PROG_NAME) != 0) {
		fprintf(stderr,
			"rose_manager: existing link pin %s is not the "
			"TS pairing link; refusing (foreign pin)\n", path);
		close(fd);
		return -1;
	}
	close(fd);
	return 1;
}

/* verify the TS pairing LIVE for a caller that is about to
 * depend on it (cmd_rotate's pre-flip check). The pin's existence
 * proves nothing: a pin left over from a previous attach points
 * at that attach's program and maps, and stat() cannot tell it
 * from the live pairing. The standard is the egress one: resolve
 * the pinned link to its program, require the pairing program's
 * name, and require the program's referenced-map set to contain
 * THIS attach's bundle map (the map both directions read). A
 * program referencing more maps than the cap fails loudly, same
 * as verify_prog_binding. Returns 0 when the pairing is live and
 * bound to the given bundle map, -1 otherwise. */
static int verify_ts_pairing_live(const char *path,
				  uint32_t bundle_map_id)
{
	struct bpf_link_info info = {};
	struct bpf_prog_info pinfo = {};
	uint32_t *map_ids = NULL;
	__u32 len = sizeof(info);
	int fd, pfd, i, found = 0, rc = -1;

	fd = bpf_obj_get(path);
	if (fd < 0) {
		fprintf(stderr, "rose_manager: TS pairing pin %s is "
			"not an openable BPF object\n", path);
		return -1;
	}
	if (bpf_obj_get_info_by_fd(fd, &info, &len) != 0 ||
	    info.type != BPF_LINK_TYPE_TCX) {
		fprintf(stderr, "rose_manager: TS pairing pin %s is "
			"not a TCX link\n", path);
		goto out;
	}
	pfd = bpf_prog_get_fd_by_id(info.prog_id);
	if (pfd < 0) {
		fprintf(stderr, "rose_manager: TS pairing prog %u "
			"cannot be opened\n", info.prog_id);
		goto out;
	}
	len = sizeof(pinfo);
	if (bpf_obj_get_info_by_fd(pfd, &pinfo, &len) != 0) {
		fprintf(stderr, "rose_manager: TS pairing prog %u "
			"info query failed\n", info.prog_id);
		close(pfd);
		goto out;
	}
	if (strcmp(pinfo.name, ROSE_TS_PROG_NAME) != 0) {
		fprintf(stderr, "rose_manager: TS pairing pin resolves "
			"to prog '%s', not %s\n", pinfo.name,
			ROSE_TS_PROG_NAME);
		close(pfd);
		goto out;
	}
	if (pinfo.nr_map_ids > ROSE_MAX_PROG_MAPS) {
		fprintf(stderr, "rose_manager: TS pairing prog %u "
			"references %u maps (> cap %d); failing loudly\n",
			info.prog_id, pinfo.nr_map_ids,
			ROSE_MAX_PROG_MAPS);
		close(pfd);
		goto out;
	}
	map_ids = calloc(pinfo.nr_map_ids ? pinfo.nr_map_ids : 1,
			 sizeof(uint32_t));
	if (!map_ids) {
		close(pfd);
		goto out;
	}
	memset(&pinfo, 0, sizeof(pinfo));
	pinfo.nr_map_ids = ROSE_MAX_PROG_MAPS;
	pinfo.map_ids = (uint64_t)(uintptr_t)map_ids;
	len = sizeof(pinfo);
	if (bpf_obj_get_info_by_fd(pfd, &pinfo, &len) != 0) {
		fprintf(stderr, "rose_manager: TS pairing prog %u "
			"map set query failed\n", info.prog_id);
		close(pfd);
		goto out;
	}
	close(pfd);
	for (i = 0; i < (int)pinfo.nr_map_ids; i++)
		if (map_ids[i] == bundle_map_id)
			found = 1;
	if (!found) {
		fprintf(stderr, "rose_manager: TS pairing prog %u is "
			"not bound to bundle map %u (stale pin from a "
			"previous attach?)\n", info.prog_id,
			bundle_map_id);
		goto out;
	}
	rc = 0;
out:
	free(map_ids);
	close(fd);
	return rc;
}

/* Phase 2 TS pairing: when the applied bundle selects
 * ROSE_TS_OFFSET, attach the ingress TSecr pairing program (TCX
 * ingress) reusing the egress bundle map, so both directions read
 * one configuration. Fail-closed: this runs BEFORE the egress
 * attach, and any failure aborts load-attach, so an offset egress
 * without its ingress pairing never goes live. The ingress object
 * ships next to the egress object (rose_ts_ingress.bpf.o in the
 * same directory) and is verified against its own sha256 manifest
 * before loading, like the egress object (A45: the manifest
 * covers EVERY object any Rose component loads). Phase 4
 * integrity batch: both objects are read ONCE and opened from
 * the verified bytes (read_verified_object + bpf_object__open_mem),
 * so the path is never re-read between check and load; signed
 * BPF is the kernel-enforced form and is toolchain-blocked on
 * this platform (platform/signexp). */
static int attach_ts_ingress(const char *obj_path, const char *iface,
			     int ifindex, const char *pin_dir,
			     int bundle_map_fd)
{
	char ipath[1024];
	char pin_path[1024];
	const char *slash = strrchr(obj_path, '/');
	struct bpf_object *iobj;
	struct bpf_program *iprog;
	struct bpf_map *imap;
	struct bpf_link *link;
	uint8_t *ibuf;
	size_t ilen = 0;
	int rc;

	if (slash)
		snprintf(ipath, sizeof(ipath), "%.*s/rose_ts_ingress.bpf.o",
			 (int)(slash - obj_path), obj_path);
	else
		snprintf(ipath, sizeof(ipath), "rose_ts_ingress.bpf.o");

	ibuf = read_verified_object(ipath, &ilen);
	if (!ibuf) {
		fprintf(stderr,
			"rose_manager: ingress pairing object %s failed "
			"its manifest check; refusing an unpaired "
			"offset\n", ipath);
		return -1;
	}
	iobj = bpf_object__open_mem(ibuf, ilen, NULL);
	free(ibuf);
	if (!iobj) {
		fprintf(stderr,
			"rose_manager: open ingress pairing object %s "
			"failed (bundle selects ROSE_TS_OFFSET; refusing "
			"an unpaired offset)\\n", ipath);
		return -1;
	}
	iprog = bpf_object__find_program_by_name(iobj, ROSE_TS_PROG_NAME);
	imap = bpf_object__find_map_by_name(iobj, ROSE_BUNDLE_MAP_NAME);
	if (!iprog || !imap) {
		fprintf(stderr,
			"rose_manager: ingress object lacks %s or %s\\n",
			ROSE_TS_PROG_NAME, ROSE_BUNDLE_MAP_NAME);
		bpf_object__close(iobj);
		return -1;
	}
	if (bpf_map__reuse_fd(imap, bundle_map_fd) != 0) {
		fprintf(stderr,
			"rose_manager: ingress bundle map reuse failed\\n");
		bpf_object__close(iobj);
		return -1;
	}
	/* the pairing resolves each flow's pinned generation,
	 * so it also reuses the active-gen and flow maps (pinned by
	 * the caller before this runs). */
	{
		struct bpf_map *amap, *fmap;
		char ppath[1024];
		int afd, ffd;

		amap = bpf_object__find_map_by_name(iobj,
						    ROSE_ACTIVE_MAP_NAME);
		fmap = bpf_object__find_map_by_name(iobj,
						    ROSE_FLOW_MAP_NAME);
		snprintf(ppath, sizeof(ppath), "%s/%s", pin_dir,
			 ROSE_ACTIVE_MAP_NAME);
		afd = bpf_obj_get(ppath);
		snprintf(ppath, sizeof(ppath), "%s/%s", pin_dir,
			 ROSE_FLOW_MAP_NAME);
		ffd = bpf_obj_get(ppath);
		if (!amap || !fmap || afd < 0 || ffd < 0 ||
		    bpf_map__reuse_fd(amap, afd) != 0 ||
		    bpf_map__reuse_fd(fmap, ffd) != 0) {
			fprintf(stderr, "rose_manager: ingress pairing "
					"cannot reuse the active/flow maps; "
					"refusing an unpaired offset\n");
			if (afd >= 0)
				close(afd);
			if (ffd >= 0)
				close(ffd);
			bpf_object__close(iobj);
			return -1;
		}
		close(afd);
		close(ffd);
	}
	bpf_program__set_expected_attach_type(iprog, BPF_TCX_INGRESS);
	if (bpf_object__load(iobj) != 0) {
		fprintf(stderr,
			"rose_manager: load ingress object failed: %s\\n",
			strerror(errno));
		bpf_object__close(iobj);
		return -1;
	}
	if (journal_log("intent attach(tcx-ingress ts-pairing) iface=%s",
			iface) != 0) {
		fprintf(stderr,
			"rose_manager: journal intent write failed; "
			"aborting before ingress attach (fail closed)\\n");
		bpf_object__close(iobj);
		return -1;
	}
	{
		DECLARE_LIBBPF_OPTS(bpf_tcx_opts, tcx_opts);

		link = bpf_program__attach_tcx(iprog, ifindex, &tcx_opts);
	}
	if (!link) {
		fprintf(stderr,
			"rose_manager: TCX ingress attach failed: %s\\n",
			strerror(errno));
		bpf_object__close(iobj);
		return -1;
	}
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_TS_LINK_NAME);
	{
		int ex = inspect_existing_link_pin(pin_path);

		if (ex < 0) {
			bpf_link__destroy(link);
			bpf_object__close(iobj);
			return -1;
		}
		if (ex == 1) {
			/* Ours: unlink + close destroys the old link
			 * before the new one takes the path. */
			int ofd = bpf_obj_get(pin_path);

			unlink(pin_path);
			if (ofd >= 0)
				close(ofd);
		}
	}
	rc = bpf_link__pin(link, pin_path);
	if (rc != 0) {
		fprintf(stderr,
			"rose_manager: pin TS link failed: %s\\n",
			strerror(-rc));
		bpf_link__destroy(link);
		bpf_object__close(iobj);
		return -1;
	}
	chmod(pin_path, 0600);
	bpf_link__destroy(link); /* pin keeps it alive */
	bpf_object__close(iobj); /* program lives via the pinned link */
	journal_log("receipt attach(tcx-ingress ts-pairing) iface=%s ok",
		    iface);
	printf("attached(tcx-ingress): ts pairing on %s, link pinned at "
	       "%s/%s\\n", iface, pin_dir, ROSE_TS_LINK_NAME);
	return 0;
}

static int detach_ts_link(const char *pin_dir, const char *iface)
{
	int fd = open_rose_dir_at(AT_FDCWD, pin_dir, PRIVATE_DIR);
	int err;

	if (fd < 0) {
		if (errno == ENOENT)
			return 0;
		goto fail;
	}
	if (unlinkat(fd, ROSE_TS_LINK_NAME, 0) != 0) {
		err = errno;
		close(fd);
		if (err == ENOENT)
			return 0;
		errno = err;
		goto fail;
	}
	close(fd);
	if (journal_log("receipt detach(tcx-ingress ts-pairing) iface=%s ok", iface) != 0)
		goto fail;
	printf("detached(tcx-ingress): ts pairing link unpinned on %s\n", iface);
	return 0;
fail:
	err = errno;
	fprintf(stderr, "rose_manager: cannot confirm TS link removal on %s: %s\n",
		iface, strerror(err));
	journal_log("UNCERTAIN: TS link removal on %s: %s", iface, strerror(err));
	latch_set("cannot confirm TS link removal");
	return -1;
}

/* Provenance resolution is defined with the apply/rotate gate
 * further down; load-attach records provenance without gating
 * on it, so it needs the declaration here. */
static int settings_provenance(const char *bundle_path,
			       const struct rose_bundle *bundle,
			       char *mode_out, size_t mode_len,
			       char *slice_out, size_t slice_len);

/* ------------------------------------------------------------------ */

/* Carrying check (stale-interface trap, proven 2026-12-10):
 * existence is not carrying. An install that recorded wlan0
 * before a move to Ethernet still finds wlan0 present but
 * down, attaches there, and every verdict reads green while
 * traffic leaves unshaped on the wired interface. This helper
 * answers, for one interface in the caller's namespace: does
 * it exist, is it administratively up, and does a main-table
 * default route (either family) leave through it. Policy
 * routing tables are deliberately not read: the Docker bump
 * and tunnel chassis carry traffic through tables this check
 * cannot see, so a main-table mismatch is reported as a
 * named field, never as a verdict by itself. A DOWN attach
 * interface is different: it carries nothing in any chassis,
 * so watch names that state NOT_PROTECTED. */
struct iface_carry {
	int exists;
	int up;
	int routes_read;
	int has_default;
	int default_via_iface;
	char default_dev[64];
};

static void iface_carry_check(const char *iface,
			      struct iface_carry *c)
{
	int ifindex, family;

	memset(c, 0, sizeof(*c));
	snprintf(c->default_dev, sizeof(c->default_dev), "none");
	ifindex = (int)if_nametoindex(iface);
	if (!ifindex)
		return;
	c->exists = 1;
	{
		int fd = socket(AF_INET, SOCK_DGRAM, 0);
		struct ifreq ifr;

		if (fd >= 0) {
			memset(&ifr, 0, sizeof(ifr));
			snprintf(ifr.ifr_name, sizeof(ifr.ifr_name),
				 "%s", iface);
			if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0 &&
			    (ifr.ifr_flags & IFF_UP))
				c->up = 1;
			close(fd);
		}
	}
	for (family = AF_INET; family <= AF_INET6;
	     family += (AF_INET6 - AF_INET)) {
		struct {
			struct nlmsghdr nlh;
			struct rtgenmsg gen;
		} req;
		char buf[32768];
		int fd, done = 0;
		long best_metric = -1;
		char best_dev[64] = "";

		fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
		if (fd < 0)
			continue;
		memset(&req, 0, sizeof(req));
		req.nlh.nlmsg_len = sizeof(req);
		req.nlh.nlmsg_type = RTM_GETROUTE;
		req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
		req.nlh.nlmsg_seq = 1;
		req.gen.rtgen_family = (unsigned char)family;
		if (send(fd, &req, sizeof(req), 0) < 0) {
			close(fd);
			continue;
		}
		while (!done) {
			struct nlmsghdr *nlh;
			ssize_t got = recv(fd, buf, sizeof(buf), 0);

			if (got <= 0)
				break;
			for (nlh = (struct nlmsghdr *)buf;
			     NLMSG_OK(nlh, (unsigned int)got);
			     nlh = NLMSG_NEXT(nlh, got)) {
				struct rtmsg *r;
				struct rtattr *a;
				int alen, oif = 0;
				long metric = 0;

				if (nlh->nlmsg_type == NLMSG_DONE) {
					done = 1;
					break;
				}
				if (nlh->nlmsg_type == NLMSG_ERROR) {
					done = 1;
					break;
				}
				if (nlh->nlmsg_type != RTM_NEWROUTE)
					continue;
				r = (struct rtmsg *)NLMSG_DATA(nlh);
				if (r->rtm_table != RT_TABLE_MAIN ||
				    r->rtm_dst_len != 0)
					continue;
				a = RTM_RTA(r);
				alen = RTM_PAYLOAD(nlh);
				for (; RTA_OK(a, alen);
				     a = RTA_NEXT(a, alen)) {
					if (a->rta_type == RTA_OIF)
						oif = (int)*(uint32_t *)
							RTA_DATA(a);
					if (a->rta_type == RTA_PRIORITY)
						metric = (long)*(uint32_t *)
							RTA_DATA(a);
					if (a->rta_type == RTA_MULTIPATH) {
						struct rtnexthop *nh =
							RTA_DATA(a);
						int nlen = RTA_PAYLOAD(a);

						for (; RTNH_OK(nh, nlen);
						     nh = RTNH_NEXT(nh)) {
							if (!oif)
								oif = nh->rtnh_ifindex;
							if (nh->rtnh_ifindex ==
							    ifindex)
								c->default_via_iface = 1;
						}
					}
				}
				if (!oif)
					continue;
				c->has_default = 1;
				if (oif == ifindex)
					c->default_via_iface = 1;
				if (best_metric < 0 ||
				    metric < best_metric) {
					char name[64] = "";

					if (if_indextoname(
						    (unsigned int)oif,
						    name)) {
						best_metric = metric;
						snprintf(best_dev,
							 sizeof(best_dev),
							 "%s", name);
					}
				}
			}
		}
		close(fd);
		c->routes_read = 1;
		/* The v4 default names the field when there is
		 * one; v6 only fills an empty field. */
		if (best_dev[0] &&
		    (family == AF_INET ||
		     strcmp(c->default_dev, "none") == 0))
			snprintf(c->default_dev,
				 sizeof(c->default_dev), "%s",
				 best_dev);
		if (family == AF_INET6)
			break;
	}
}

/* Subcommand: load-attach                                             */
/* ------------------------------------------------------------------ */

/* Interface names are kernel names: at most 15 bytes, no slash,
 * no whitespace, no shell metacharacters. Validated before any
 * effect and again before the name is handed to a child process
 * as a single argv element. */
static int valid_iface_name(const char *iface)
{
	size_t i, n;

	if (!iface)
		return 0;
	n = strlen(iface);
	if (n == 0 || n >= 16)
		return 0;
	for (i = 0; i < n; i++) {
		char c = iface[i];

		if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		      (c >= '0' && c <= '9') || c == '_' || c == '-' ||
		      c == '.'))
			return 0;
	}
	return 1;
}

/* Count classic TC egress filters on an interface by fork/exec
 * of the absolute tc path with a sanitized environment. No
 * shell or PATH lookup. Returns the count, or -1 when the audit could not be
 * performed, which the caller treats as a refusal: strict
 * coexistence cannot be asserted from a failed audit. */
static int count_classic_egress_filters(const char *iface)
{
	int pipefd[2];
	pid_t pid;
	int status, count = 0;
	char buf[4096];
	ssize_t r;
	char *argv[7];

	if (!valid_iface_name(iface))
		return -1;
	argv[0] = "/usr/sbin/tc";
	argv[1] = "filter";
	argv[2] = "show";
	argv[3] = "dev";
	argv[4] = (char *)iface;
	argv[5] = "egress";
	argv[6] = NULL;
	if (pipe(pipefd) != 0)
		return -1;
	pid = fork();
	if (pid < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	if (pid == 0) {
		int devnull = open("/dev/null", O_WRONLY);

		dup2(pipefd[1], STDOUT_FILENO);
		if (devnull >= 0)
			dup2(devnull, STDERR_FILENO);
		close(pipefd[0]);
		close(pipefd[1]);
		rose_exec_sanitized(argv);
		_exit(127);
	}
	close(pipefd[1]);
	/* Drain fully and count line starts as they stream: a fixed
	 * capture buffer would undercount filters past its end and
	 * could assert coexistence over a filter it never saw. */
	{
		int at_line_start = 1;
		size_t match = 0;
		static const char needle[] = "filter ";

		while ((r = read(pipefd[0], buf, sizeof(buf))) > 0) {
			ssize_t i;

			for (i = 0; i < r; i++) {
				char c = buf[i];

				if (at_line_start) {
					if (c == needle[match]) {
						match++;
						if (match == sizeof(needle) - 1) {
							count++;
							at_line_start = 0;
							match = 0;
						}
					} else {
						at_line_start = 0;
						match = 0;
					}
				}
				if (c == '\n') {
					at_line_start = 1;
					match = 0;
				}
			}
		}
		if (r < 0) {
			close(pipefd[0]);
			while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
				;
			return -1;
		}
	}
	close(pipefd[0]);
	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return -1;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		return -1;
	return count;
}

#include "rose_attach.inc"

/* ------------------------------------------------------------------ */
/* Read provenance from the settings file only after recomputing its
 * digest and matching it to the bundle. Missing or invalid settings
 * leave the derivation mode unknown. The slice hash records the source
 * file and is not part of the settings digest.
 */
/* ------------------------------------------------------------------ */

static int settings_provenance(const char *bundle_path,
			       const struct rose_bundle *bundle,
			       char *mode_out, size_t mode_len,
			       char *slice_out, size_t slice_len)
{
	static struct set_kv kvs[128];
	static const char hexd[] = "0123456789abcdef";
	char settings_path[1024];
	struct rose_canon_fields f;
	const char *claim, *mode, *slice;
	char canon[2048], hex[65];
	uint8_t dig[32];
	size_t blen;
	int n, i;
	long v;
	unsigned long long uv;

	mode_out[0] = '\0';
	slice_out[0] = '\0';
	blen = strlen(bundle_path);
	if (blen <= 11 ||
	    strcmp(bundle_path + blen - 11, ".bundle.bin") != 0)
		return 0;
	snprintf(settings_path, sizeof(settings_path), "%.*s.settings",
		 (int)(blen - 11), bundle_path);
	n = rose_parse_settings_file(settings_path, kvs, 128);
	if (n < 0)
		return 0;
	claim = set_get(kvs, n, "meta.content_digest_sha256");
	if (!claim || strlen(claim) != 64)
		return 0;
	memset(&f, 0, sizeof(f));
#define PROV_U32(field, key) do { \
		if (set_long(kvs, n, key, &v) != 0 || v < 0 || \
		    v > 4294967295L) \
			return 0; \
		f.field = (uint32_t)v; } while (0)
#define PROV_LONG(field, key) do { \
		if (set_long(kvs, n, key, &v) != 0) \
			return 0; \
		f.field = v; } while (0)
	PROV_U32(profile_id, "canon.profile_id");
	PROV_U32(revision, "canon.revision");
	if (set_ull(kvs, n, "canon.epoch", &uv) != 0)
		return 0;
	f.epoch = uv;
	PROV_U32(ttl_v4, "canon.ttl_v4");
	PROV_U32(hop_limit_v6, "canon.hop_limit_v6");
	PROV_U32(window, "canon.window");
	PROV_U32(mss_v4, "canon.mss_v4");
	PROV_U32(mss_v6, "canon.mss_v6");
	PROV_U32(wscale, "canon.wscale");
	{
		const char *o = set_get(kvs, n, "canon.options");
		const char *d = set_get(kvs, n, "canon.df_ipid");
		const char *t = set_get(kvs, n, "canon.ts_policy");

		if (!o || !d || !t)
			return 0;
		snprintf(f.options, sizeof(f.options), "%s", o);
		if (strcmp(d, "keep") == 0)
			f.df_ipid_zero = 0;
		else if (strcmp(d, "df_set_ipid_zero") == 0)
			f.df_ipid_zero = 1;
		else
			return 0;
		if (strcmp(t, "keep") == 0)
			f.ts_offset_policy = 0;
		else if (strcmp(t, "offset") == 0)
			f.ts_offset_policy = 1;
		else
			return 0;
	}
	if (set_long(kvs, n, "canon.ts_offset", &v) != 0)
		return 0;
	f.ts_offset = (int32_t)v;
	PROV_LONG(st_timestamps, "canon.stack.timestamps");
	PROV_LONG(st_window_scaling, "canon.stack.window_scaling");
	PROV_LONG(st_sack, "canon.stack.sack");
	PROV_LONG(st_ecn, "canon.stack.ecn");
	PROV_LONG(st_default_ttl, "canon.stack.default_ttl");
	PROV_LONG(st_rwnd_init, "canon.stack.rwnd_init");
	PROV_LONG(st_window_clamp, "canon.stack.window_clamp");
	PROV_LONG(st_advmss_v4, "canon.stack.route_advmss_v4");
	PROV_LONG(st_advmss_v6, "canon.stack.route_advmss_v6");
#undef PROV_U32
#undef PROV_LONG
	/* Form v5: the provenance meta lines are required and
	 * filled verbatim from the file (the mode is a digest
	 * input; the slice hash is recorded provenance, not
	 * digested). A file without them was not written by a
	 * v5 generator and cannot authenticate. */
	{
		const char *dm = set_get(kvs, n, "meta.derivation_mode");
		const char *ss = set_get(kvs, n, "meta.slice_sha256");
		const char *dv = set_get(kvs, n,
					"meta.derivation_version");

		if (!dm || !ss || !dv || strcmp(dv, "v1") != 0)
			return 0;
		snprintf(f.derivation_mode, sizeof(f.derivation_mode),
			 "%s", dm);
		snprintf(f.slice_sha256, sizeof(f.slice_sha256),
			 "%s", ss);
	}
	rose_canonical_serialize(&f, canon, sizeof(canon));
	rose_sha256((const uint8_t *)canon, strlen(canon), dig);
	for (i = 0; i < 32; i++) {
		hex[2 * i] = hexd[dig[i] >> 4];
		hex[2 * i + 1] = hexd[dig[i] & 15];
	}
	hex[64] = '\0';
	if (strcmp(hex, claim) != 0)
		return 0;
	if (memcmp(dig, bundle->profile_digest, 16) != 0)
		return 0;
	mode = set_get(kvs, n, "meta.derivation_mode");
	if (!mode ||
	    (strcmp(mode, "derived-from-secret") != 0 &&
	     strcmp(mode, "explicit-slice") != 0))
		return 0;
	snprintf(mode_out, mode_len, "%s", mode);
	slice = set_get(kvs, n, "meta.slice_sha256");
	if (slice && strlen(slice) == 64)
		snprintf(slice_out, slice_len, "%s", slice);
	return 1;
}

/* An identity secret is in force for this installation when the
 * secret file exists beside the state file (A86: the epoch
 * counter and the identity secret live beside the state file,
 * not in it). The manager never reads the secret itself; its
 * presence is the installation's declaration that generation
 * is identity-seeded, which is what arms the provenance gate. */
static int identity_secret_in_force(void)
{
	char path[1100];
	const char *slash = strrchr(state_path, '/');

	if (slash)
		snprintf(path, sizeof(path), "%.*s/identity-secret",
			 (int)(slash - state_path), state_path);
	else
		snprintf(path, sizeof(path), "identity-secret");
	return access(path, F_OK) == 0;
}

/* The provenance gate, shared by apply and rotate (the two
 * verbs that write a bundle into a live installation;
 * load-attach is the founding act and is not gated: its input
 * integrity is the packaged census's layer, and gating it
 * would make the packaged boot override against its own
 * shipped profile; it RECORDS provenance like the others).
 * Returns 0 when the verb may proceed, 1 when it must refuse
 * (the refusal is printed and journaled here, before any
 * effect). On an override proceed, suffix_out carries the
 * journal suffix the caller attaches to its intent and
 * receipt lines: the codebase's guarded-escape pattern
 * (--override requires --reason; the journal records the
 * operator and the reason; there is no timeout and no silent
 * path). Derived bundles are unaffected, and with no identity
 * secret in force the gate does not exist. */
static int provenance_gate(const char *cmd,
			   const struct rose_bundle *bundle,
			   const char *mode, const char *slice_sha,
			   int override, const char *reason,
			   char *suffix, size_t suffix_len)
{
	suffix[0] = '\0';
	if (!identity_secret_in_force())
		return 0;
	if (mode && strcmp(mode, "derived-from-secret") == 0)
		return 0;
	if (override && (!reason || !*reason)) {
		fprintf(stderr, "rose_manager: %s: --override "
			"requires --reason TEXT (the reason is "
			"journaled)\n", cmd);
		return 1;
	}
	if (override) {
		const char *op = getenv("USER");

		if (!op || !*op)
			op = "unknown";
		snprintf(suffix, suffix_len,
			 " (operator provenance override: operator=%s "
			 "reason=\"%s\")", op, reason);
		return 0;
	}
	{
		const char *token = strcmp(cmd, "rotate") == 0
			? "ROTATE_BLOCKED_PROVENANCE"
			: "APPLY_BLOCKED_PROVENANCE";

		journal_log("refused %s profile=%u revision=%u "
			    "epoch=%llu: %s mode=%s slice_sha256=%s "
			    "(an identity secret is in force; this "
			    "bundle's values did not arrive as the "
			    "secret's draw)", cmd, bundle->profile_id,
			    bundle->profile_revision,
			    (unsigned long long)bundle->profile_epoch,
			    token, mode ? mode : "unknown",
			    slice_sha && *slice_sha ? slice_sha : "none");
		fprintf(stderr, "rose_manager: %s refused: state=%s "
			"profile=%u revision=%u epoch=%llu mode=%s: an "
			"identity secret is in force for this "
			"installation, and this bundle's provenance is "
			"not derived-from-secret; refusing to apply it "
			"silently (joint-wiring fix batch, adversary "
			"A2/A3). Pass --override --reason TEXT to apply "
			"it as a journaled operator decision.\n",
			cmd, token, bundle->profile_id,
			bundle->profile_revision,
			(unsigned long long)bundle->profile_epoch,
			mode ? mode : "unknown");
		printf("state=%s profile=%u mode=%s\n", token,
		       bundle->profile_id, mode ? mode : "unknown");
		return 1;
	}
}

/* ------------------------------------------------------------------ */
/* Subcommand: apply (bundle rotation through the pinned map)          */
/* ------------------------------------------------------------------ */

/* A76 (Bart's ruling): the stock initial TTL set. The A64
 * plausibility guard lives at the generator; the manager's
 * boundary is not silent either. A bundle applied or rotated
 * in with a TTL outside this set is journaled as a
 * NONSTOCK_TTL anomaly and surfaced in status, NOT refused:
 * the wire-proof fixtures depend on the wider envelope
 * (harness ttl 63, manager ttl 117) and their intent is
 * legitimate in the lab. What dies is the silence, not the
 * envelope. */
static int cfg_set_rot_window(const char *pin_dir, int open_window);

static int ttl_is_stock(int v)
{
	return v == 32 || v == 60 || v == 64 || v == 128;
}

static void journal_nonstock_ttl(const struct rose_bundle *b,
				 const char *where)
{
	if ((b->enable_flags & ROSE_EN_TTL) && !ttl_is_stock(b->ttl_v4))
		journal_log("NONSTOCK_TTL anomaly (%s): bundle ttl_v4=%u "
			    "outside the stock initial set {32, 60, 64, "
			    "128} (A76; surfaced, not refused)",
			    where, b->ttl_v4);
	if ((b->enable_flags & ROSE_EN_HOP_LIMIT) &&
	    !ttl_is_stock(b->hop_limit_v6))
		journal_log("NONSTOCK_TTL anomaly (%s): bundle "
			    "hop_limit_v6=%u outside the stock initial "
			    "set {32, 60, 64, 128} (A76; surfaced, not "
			    "refused)", where, b->hop_limit_v6);
}

static int cmd_apply(const char *bundle_path, const char *pin_dir,
		     uint32_t prog_id, const char *prog_tag_hex,
		     int allow_regression, int override,
		     const char *reason)
{
	struct rose_bundle bundle;
	struct rose_state st;
	char pin_path[1024];
	uint32_t expect_ids[7];
	uint8_t tag[8];
	const uint8_t *tagp = NULL;
	int stats_fd = -1, scratch_fd = -1;
	int flow_fd = -1, active_fd = -1, fscratch_fd = -1;
	int cfg_fd = -1;
	__u32 apply_key = 0;
	int map_fd, rc, i;
	int apply_pairing_was_present = 0; /* A39 reconcile state */
	char err[192];
	/* Provenance: resolved from the
	 * bundle's authenticated settings file below; prov_suffix
	 * carries the override marker into the intent and receipt
	 * journal lines. */
	char prov_mode[24], prov_slice[65], prov_suffix[1024];
	int prov_have = 0;

	if (context_guard() != 0)
		return 1;
	capability_posture();
	if (ensure_pin_dir_private(pin_dir) != 0)
		return 1;
	if (load_bundle_file(bundle_path, &bundle) != 0)
		return 1;

	/* identity is MANDATORY for apply. Program ID and tag come
	 * from the command line or from the attach-time state file; if
	 * neither supplies both, apply refuses. An apply that writes a
	 * map it has not bound to a verified program is the hole the
	 * adversary named, so there is no unidentified apply path. */
	state_load(&st);
	/* the state gate runs before ANY field is read from
	 * the file, including the identity derivation below. */
	{
		int gate_rc = state_refuse_untrusted("apply", &st);

		if (gate_rc != 0)
			return gate_rc;
	}
	if (!prog_id && st.present)
		prog_id = st.prog_id;
	if (prog_tag_hex) {
		if (strlen(prog_tag_hex) != 16) {
			fprintf(stderr,
				"rose_manager: --prog-tag must be 16 hex chars\n");
			return 1;
		}
		for (i = 0; i < 8; i++)
			if (hex_decode_byte(prog_tag_hex + i * 2,
					    &tag[i]) != 0) {
				fprintf(stderr,
					"rose_manager: bad --prog-tag\n");
				return 1;
			}
		tagp = tag;
	} else if (st.present && st.has_tag) {
		tagp = st.prog_tag;
	}
	if (!prog_id || !tagp) {
		fprintf(stderr,
			"rose_manager: apply requires program identity "
			"(prog ID + tag) from --prog-id/--prog-tag or the "
			"attach state file; refusing unidentified apply\n");
		return 1;
	}
	if (st.present && st.prog_id && prog_id != st.prog_id) {
		fprintf(stderr,
			"rose_manager: --prog-id %u disagrees with attach "
			"state (prog %u); refusing\n", prog_id, st.prog_id);
		return 1;
	}
	/* Boot binding (A9, partial): attach state from a previous boot
	 * is stale by definition (bpffs pins do not survive a reboot);
	 * refuse rather than guess. The context guard's netns/UID lines
	 * remain logging; boot_id is the part actually verified. */
	if (st.present) {
		char boot[64];

		read_boot_id(boot, sizeof(boot));
		if (strcmp(boot, st.boot_id) != 0) {
			fprintf(stderr,
				"rose_manager: attach state is from boot %s, "
				"current boot is %s; re-run load-attach\n",
				st.boot_id, boot);
			return 1;
		}
	}
	/* revision monotonicity + digest consistency. */
	if (state_check_bundle(&st, &bundle, allow_regression, err,
			       sizeof(err)) != 0) {
		fprintf(stderr, "rose_manager: %s\n", err);
		return 1;
	}
	/* Provenance gate: with an
	 * identity secret in force, a bundle whose values did not
	 * arrive as the secret's draw is refused here, before any
	 * map is opened, unless the operator overrides with a
	 * journaled reason. state_check_bundle has admitted the
	 * bundle's consistency; this gate judges its origin. The
	 * provenance is recorded against the state entry
	 * state_check_bundle just set, and lands with the verb's
	 * state_save. */
	prov_have = settings_provenance(bundle_path, &bundle,
					prov_mode, sizeof(prov_mode),
					prov_slice, sizeof(prov_slice));
	if (provenance_gate("apply", &bundle,
			    prov_have ? prov_mode : NULL,
			    prov_have ? prov_slice : NULL,
			    override, reason,
			    prov_suffix, sizeof(prov_suffix)) != 0)
		return 1;
	state_record_provenance(&st, &bundle,
				prov_have ? prov_mode : NULL,
				prov_have ? prov_slice : NULL);

	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_BUNDLE_MAP_NAME);
	map_fd = bpf_obj_get(pin_path);
	if (map_fd < 0) {
		fprintf(stderr, "rose_manager: cannot open pinned map %s: %s\n",
			pin_path, strerror(errno));
		return 2;
	}
	if (verify_bundle_map_abi(map_fd, &expect_ids[0]) != 0)
		goto fail2;
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_STATS_MAP_NAME);
	stats_fd = bpf_obj_get(pin_path);
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_SCRATCH_MAP_NAME);
	scratch_fd = bpf_obj_get(pin_path);
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_FLOW_MAP_NAME);
	flow_fd = bpf_obj_get(pin_path);
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_ACTIVE_MAP_NAME);
	active_fd = bpf_obj_get(pin_path);
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_FLOW_SCRATCH_MAP_NAME);
	fscratch_fd = bpf_obj_get(pin_path);
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_CFG_MAP_NAME);
	cfg_fd = bpf_obj_get(pin_path);
	if (stats_fd < 0 || scratch_fd < 0 || flow_fd < 0 ||
	    active_fd < 0 || fscratch_fd < 0 || cfg_fd < 0) {
		fprintf(stderr,
			"rose_manager: a pinned map is missing; the "
			"attach state is incomplete, refusing apply\n");
		goto fail2;
	}
	if (map_id_of(stats_fd, &expect_ids[1]) != 0 ||
	    map_id_of(scratch_fd, &expect_ids[2]) != 0 ||
	    map_id_of(flow_fd, &expect_ids[3]) != 0 ||
	    map_id_of(active_fd, &expect_ids[4]) != 0 ||
	    map_id_of(fscratch_fd, &expect_ids[5]) != 0 ||
	    map_id_of(cfg_fd, &expect_ids[6]) != 0)
		goto fail2;
	/* Apply writes the ACTIVE generation's slot: the
	 * reconfiguration path replaces the configuration new flows
	 * are adopting; pinned flows keep their slot until the next
	 * rotation overwrites it (the recorded slot-recycling
	 * limit). */
	{
		__u32 zero = 0;

		if (bpf_map_lookup_elem(active_fd, &zero,
					&apply_key) != 0 ||
		    apply_key >= ROSE_GENERATIONS) {
			fprintf(stderr, "rose_manager: active generation "
					"is unreadable or out of range; "
					"refusing apply\n");
			goto fail2;
		}
	}
	close(stats_fd);
	close(scratch_fd);
	close(flow_fd);
	close(active_fd);
	close(fscratch_fd);
	close(cfg_fd);
	stats_fd = scratch_fd = flow_fd = active_fd = fscratch_fd = -1;
	cfg_fd = -1;
	/* full referenced-map set equality, checked through fds
	 * obtained NOW (checker F-8: no re-resolution by path later). */
	if (verify_prog_binding(prog_id, tagp, expect_ids, 7) != 0)
		goto fail2;
	printf("identity: prog %u (tag verified) bound to full map set "
	       "{%u,%u,%u,%u,%u,%u,%u}\n", prog_id, expect_ids[0],
	       expect_ids[1], expect_ids[2], expect_ids[3],
	       expect_ids[4], expect_ids[5], expect_ids[6]);
	{
		char digest_hex[33];
		char apply_extra[1200];

		hex_encode(bundle.profile_digest, 16, digest_hex);
		snprintf(apply_extra, sizeof(apply_extra), "%s%s",
			 allow_regression ?
				" (operator regression override)" : "",
			 prov_suffix);
		if (journal_log("intent apply profile=%u revision=%u "
				"epoch=%llu digest=%s%s",
				bundle.profile_id,
				bundle.profile_revision,
				(unsigned long long)bundle.profile_epoch,
				digest_hex, apply_extra) != 0) {
			fprintf(stderr,
				"rose_manager: journal intent write failed; "
				"aborting before effect (fail closed, A8)\n");
			goto fail2;
		}
	}
	/* the TS pairing follows the APPLIED bundle, not only
	 * the attach-time one. Before this fix, pairing was decided
	 * once in load-attach, so a KEEP -> OFFSET apply went live
	 * unpaired (the exact state load-attach refuses to create)
	 * and an OFFSET -> KEEP apply left the pairing attached
	 * unowned. Reconcile on every apply:
	 *   - OFFSET with no pairing pinned: attach it BEFORE the
	 *     bundle write (it reads the still-current bundle, whose
	 *     ts_offset is 0 under KEEP, so it is a no-op until the
	 *     write lands). Needs the object path recorded at
	 *     attach; without it, refuse BEFORE any effect.
	 *   - KEEP with a pairing pinned: detach it AFTER the write
	 *     (under the new bundle its offset reads 0, so it is a
	 *     no-op in the interval, then it is gone). */
	{
		char ts_pin[1024];
		int pairing_present;

		snprintf(ts_pin, sizeof(ts_pin), "%s/%s", pin_dir,
			 ROSE_TS_LINK_NAME);
		pairing_present = access(ts_pin, F_OK) == 0;
		if (bundle.ts_policy == ROSE_TS_OFFSET &&
		    !pairing_present) {
			int ifindex;

			if (!st.obj_path[0]) {
				fprintf(stderr,
					"rose_manager: apply would create "
					"an unpaired TS offset, and the "
					"state file records no object "
					"path to attach the pairing from; "
					"refusing before effect (A39: "
					"re-attach once to record it)\n");
				goto fail2;
			}
			ifindex = st.iface[0] ?
				(int)if_nametoindex(st.iface) : 0;
			if (!ifindex ||
			    attach_ts_ingress(st.obj_path, st.iface,
					      ifindex, pin_dir,
					      map_fd) != 0) {
				fprintf(stderr,
					"rose_manager: TS pairing attach "
					"failed; refusing the apply before "
					"the bundle write (A39)\n");
				goto fail2;
			}
			pairing_present = 1;
		}
		/* Stash for the post-write half. */
		apply_pairing_was_present = pairing_present;
	}
	rc = write_bundle_verified(map_fd, apply_key, &bundle);
	close(map_fd);
	if (rc == -2)
		return 3;
	if (rc != 0)
		return 2;
	{
		char apply_extra[1200];

		snprintf(apply_extra, sizeof(apply_extra), "%s%s",
			 allow_regression ?
				" (operator regression override)" : "",
			 prov_suffix);
		journal_log("receipt apply profile=%u revision=%u "
			    "epoch=%llu verified%s",
			    bundle.profile_id, bundle.profile_revision,
			    (unsigned long long)bundle.profile_epoch,
			    apply_extra);
	}
	journal_nonstock_ttl(&bundle, "apply");
	if (state_save(&st) != 0) {
		/* the write is verified in the map but the
		 * RECORD of it failed. The record is what every
		 * later decision reads, so this is UNCERTAIN,
		 * latch-worthy, exactly like an unverifiable
		 * write: reporting success would leave a stale
		 * record for the monotonicity rules to enforce
		 * against. (record_attach_state now latches the
		 * same way: attach creates the record,
		 * and a failed create is not a success.) */
		fprintf(stderr, "UNCERTAIN: state save failed after "
			"verified apply (profile_id=%u revision=%u). "
			"No retry (uncertainty latch).\n",
			bundle.profile_id, bundle.profile_revision);
		journal_log("UNCERTAIN: state save failed after verified apply "
			    "(profile_id=%u revision=%u)",
			    bundle.profile_id, bundle.profile_revision);
		latch_set("state save failed after verified apply");
		return 3;
	}
	/* A39, post-write half: a KEEP bundle must not leave a
	 * pairing attached unowned. */
	if (bundle.ts_policy == ROSE_TS_KEEP &&
	    apply_pairing_was_present && detach_ts_link(pin_dir, st.iface) != 0)
		return 3;
	print_bundle_summary("bundle_applied", &bundle);
	return 0;
fail2:
	if (stats_fd >= 0)
		close(stats_fd);
	if (scratch_fd >= 0)
		close(scratch_fd);
	if (flow_fd >= 0)
		close(flow_fd);
	if (active_fd >= 0)
		close(active_fd);
	if (fscratch_fd >= 0)
		close(fscratch_fd);
	if (cfg_fd >= 0)
		close(cfg_fd);
	close(map_fd);
	return 2;
}

/* ------------------------------------------------------------------ */
/* Subcommand: status                                                  */
/* ------------------------------------------------------------------ */

/* Mirror of struct rose_stats in maps.h (userspace copy, size-checked). */
struct rose_stats_user {
	uint64_t packets, parse_errors, bundle_invalid, not_tcp, not_syn;
	uint64_t ttl_rewritten, syn_rewritten, template_miss, csum_errors;
	uint64_t resized;
	uint64_t apply_errors;
	uint64_t ttl_preserved;
	uint64_t frag_skips;
	uint64_t df_ipid_applied;
	uint64_t ts_offset_applied;
	uint64_t flow_pins;
	uint64_t flow_hits;
	uint64_t flow_pin_adoptions;
	uint64_t flow_pin_misses;
	uint64_t ttl_socket_chosen_v4;
	uint64_t ttl_socket_chosen_v6;
	uint64_t ttl_mcast_pass;
	uint64_t fwd_pass;
	uint64_t membership_fallback;
	uint64_t parse_not_ip;
	uint64_t parse_bounds;
	uint64_t parse_unsupported;
	uint64_t jumbo_pass;
	uint64_t parse_unclassified;
};

/* Read the active generation from the pinned active map.
 * Returns 0 and sets *out on success. */
static int read_active_gen(const char *pin_dir, __u32 *out)
{
	char pin_path[1024];
	__u32 key = 0, gen = 0;
	int fd, rc = -1;

	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_ACTIVE_MAP_NAME);
	fd = bpf_obj_get(pin_path);
	if (fd < 0)
		return -1;
	if (bpf_map_lookup_elem(fd, &key, &gen) == 0 &&
	    gen < ROSE_GENERATIONS) {
		*out = gen;
		rc = 0;
	}
	close(fd);
	return rc;
}

static int cmd_status(const char *pin_dir)
{
	char pin_path[1024];
	struct rose_bundle b;
	__u32 key = 0;
	int map_fd;

	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_BUNDLE_MAP_NAME);
	map_fd = bpf_obj_get(pin_path);
	if (map_fd < 0) {
		printf("status: no pinned bundle map at %s (not attached by "
		       "this manager)\n", pin_path);
		return 0;
	}
	/* Status reports the ACTIVE generation's bundle:
	 * slot 0 alone is stale the moment a rotation lands. */
	{
		__u32 gen = 0;

		if (read_active_gen(pin_dir, &gen) == 0) {
			printf("active_generation: %u\n", gen);
			key = gen;
		}
	}
	if (bpf_map_lookup_elem(map_fd, &key, &b) == 0) {
		/* status applies the same acceptance rules as apply,
		 * including the exact abi_version; a magic+VALID check
		 * alone would call a foreign-ABI bundle healthy. */
		if (b.magic == ROSE_MAGIC &&
		    b.abi_version == ROSE_ABI_VERSION &&
		    (b.flags & ROSE_BUNDLE_F_VALID)) {
			struct rose_state pst;
			int k2, found_prov = 0;

			print_bundle_summary("bundle_in_map", &b);
			/* Provenance of the active bundle
			 *: the record
			 * the bundle-writing verbs left in the
			 * attach state, matched on the full
			 * (profile, revision, epoch, digest)
			 * identity, so a mixed record is visible
			 * here rather than only in the journal. */
			state_load(&pst);
			for (k2 = 0; k2 < pst.nprof; k2++)
				if (pst.prof_id[k2] == b.profile_id &&
				    pst.prof_rev[k2] == b.profile_revision &&
				    pst.prof_epoch[k2] == b.profile_epoch &&
				    memcmp(pst.prof_digest[k2],
					   b.profile_digest, 16) == 0) {
					found_prov = 1;
					break;
				}
			if (found_prov && pst.prof_prov[k2][0])
				printf("provenance: %s (slice sha256 "
				       "%s; recorded in the attach "
				       "state when the bundle was "
				       "written)\n", pst.prof_prov[k2],
				       pst.prof_slice[k2][0] ?
					       pst.prof_slice[k2] : "none");
			else
				printf("provenance: not recorded for "
				       "the active bundle (no provenance "
				       "in the attach state)\n");
		} else
			printf("bundle_in_map: INVALID (magic=0x%08x "
			       "abi=%u flags=0x%x) - protection NOT "
			       "active\n", b.magic, b.abi_version, b.flags);
		if (b.magic == ROSE_MAGIC &&
		    b.abi_version == ROSE_ABI_VERSION &&
		    (b.flags & ROSE_BUNDLE_F_VALID) &&
		    (((b.enable_flags & ROSE_EN_TTL) &&
		      !ttl_is_stock(b.ttl_v4)) ||
		     ((b.enable_flags & ROSE_EN_HOP_LIMIT) &&
		      !ttl_is_stock(b.hop_limit_v6))))
			printf("status: ANOMALY: NONSTOCK_TTL: the "
			       "active bundle's initial TTL/hop-limit "
			       "is outside the stock set {32, 60, 64, "
			       "128} (A76). Surfaced, not refused: it "
			       "arrived through the verified apply "
			       "path.\n");
	}
	close(map_fd);
	/* A27 (pulled forward from Phase 4 per supervisor pass 5):
	 * a pinned bundle map with NO attach state file is an anomaly
	 * worth naming every time status runs. The state file is what
	 * apply binds identity and monotonicity to; attached-but-
	 * stateless otherwise degrades silently (apply refuses, but
	 * nothing says why the record is missing). */
	{
		struct rose_state st;

		state_load(&st);
		if (!st.present)
			printf("status: ANOMALY: bundle map is pinned but "
			       "no attach state file exists (%s): "
			       "attached-but-stateless. Apply will refuse "
			       "until state is repaired or the program is "
			       "re-attached.\n", state_path);
		else if (st.integrity_failed)
			printf("status: ANOMALY: state file %s failed "
			       "its integrity check (%s): the file is "
			       "present but untrusted, and "
			       "state-dependent commands refuse until "
			       "it is repaired, restored from a cleanup "
			       "archive, or removed (A27).\n",
			       state_path, st.integrity_err);
		else {
			char err[256];

			if (state_journal_behind(&st, err, sizeof(err)))
				printf("status: ANOMALY: %s; "
				       "state-dependent commands refuse "
				       "(A27).\n", err);
		}
	}
	printf("uncertain_latch: %s\n",
	       latch_is_set() ? "SET (mutations refused; clear with "
				"clear-latch after inspecting state)"
			      : "clear");
	/* The recorded native initials (R2): status reports the
	 * recording and its source only. The values themselves
	 * are never printed, here or anywhere: they appear in
	 * no artifact, digest, journal, or status line (A48/A65;
	 * checker traceroute read, item 4). A recorded 255 is
	 * an anomaly, named as such. */
	{
		int nv4, nv6;
		const char *nsrc = read_recorded_native(pin_dir,
							&nv4, &nv6);

		if (nsrc)
				printf("native_ttl: recorded (source %s)\n",
				       nsrc);
		else
			printf("native_ttl: not recorded\n");
		if (nv4 == 255 || nv6 == 255)
			printf("status: ANOMALY: a recorded native "
			       "initial is 255 (A66). The measurement "
			       "is on record, but no ordinary stack "
			       "ships 255 as its initial; membership "
			       "decisions are suspect until the "
			       "native is re-measured or declared.\n");
	}


	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_STATS_MAP_NAME);
	map_fd = bpf_obj_get(pin_path);
	if (map_fd >= 0) {
		int ncpu = libbpf_num_possible_cpus();
		struct rose_stats_user *vals;
		struct rose_stats_user sum = {};
		int i;

		if (ncpu > 0) {
			vals = calloc((size_t)ncpu, sizeof(*vals));
			if (vals && bpf_map_lookup_elem(map_fd, &key, vals) == 0) {
				for (i = 0; i < ncpu; i++) {
					sum.packets += vals[i].packets;
					sum.parse_errors += vals[i].parse_errors;
					sum.bundle_invalid += vals[i].bundle_invalid;
					sum.not_tcp += vals[i].not_tcp;
					sum.not_syn += vals[i].not_syn;
					sum.ttl_rewritten += vals[i].ttl_rewritten;
					sum.syn_rewritten += vals[i].syn_rewritten;
					sum.template_miss += vals[i].template_miss;
					sum.csum_errors += vals[i].csum_errors;
					sum.resized += vals[i].resized;
					sum.apply_errors += vals[i].apply_errors;
					sum.ttl_preserved += vals[i].ttl_preserved;
					sum.frag_skips += vals[i].frag_skips;
					sum.df_ipid_applied +=
						vals[i].df_ipid_applied;
					sum.ts_offset_applied +=
						vals[i].ts_offset_applied;
					sum.flow_pins += vals[i].flow_pins;
					sum.flow_hits += vals[i].flow_hits;
					sum.flow_pin_adoptions +=
						vals[i].flow_pin_adoptions;
					sum.flow_pin_misses +=
						vals[i].flow_pin_misses;
				sum.ttl_socket_chosen_v4 +=
						vals[i].ttl_socket_chosen_v4;
				sum.ttl_socket_chosen_v6 +=
						vals[i].ttl_socket_chosen_v6;
				sum.ttl_mcast_pass +=
						vals[i].ttl_mcast_pass;
				sum.fwd_pass += vals[i].fwd_pass;
				sum.membership_fallback +=
						vals[i].membership_fallback;
				sum.parse_not_ip += vals[i].parse_not_ip;
				sum.parse_bounds += vals[i].parse_bounds;
				sum.parse_unsupported +=
						vals[i].parse_unsupported;
				sum.jumbo_pass += vals[i].jumbo_pass;
				sum.parse_unclassified +=
						vals[i].parse_unclassified;
				}
				printf("stats: packets=%" PRIu64
				       " parse_errors=%" PRIu64
				       " bundle_invalid=%" PRIu64
				       " not_tcp=%" PRIu64
				       " not_syn=%" PRIu64
				       " ttl_rewritten=%" PRIu64
				       " syn_rewritten=%" PRIu64
				       " template_miss=%" PRIu64
				       " csum_errors=%" PRIu64
				       " resized=%" PRIu64
				       " apply_errors=%" PRIu64
				       " ttl_preserved=%" PRIu64
				       " frag_skips=%" PRIu64
				       " df_ipid_applied=%" PRIu64
				       " ts_offset_applied=%" PRIu64
				       " flow_pins=%" PRIu64
				       " flow_hits=%" PRIu64
				       " flow_pin_adoptions=%" PRIu64
				       " flow_pin_misses=%" PRIu64
				       " ttl_socket_chosen_v4=%" PRIu64
				       " ttl_socket_chosen_v6=%" PRIu64
				       " ttl_mcast_pass=%" PRIu64
				       " fwd_pass=%" PRIu64
				       " membership_fallback=%" PRIu64 "\n",
				       sum.packets, sum.parse_errors,
				       sum.bundle_invalid, sum.not_tcp,
				       sum.not_syn, sum.ttl_rewritten,
				       sum.syn_rewritten, sum.template_miss,
				       sum.csum_errors, sum.resized,
				       sum.apply_errors, sum.ttl_preserved,
				       sum.frag_skips, sum.df_ipid_applied,
				       sum.ts_offset_applied,
				       sum.flow_pins, sum.flow_hits,
				       sum.flow_pin_adoptions,
				       sum.flow_pin_misses,
				       sum.ttl_socket_chosen_v4,
				       sum.ttl_socket_chosen_v6,
				       sum.ttl_mcast_pass, sum.fwd_pass,
				       sum.membership_fallback);
				/* the A79 class counters are printed
				 * as a decomposition of their aggregates,
				 * not as flat peers of them: a reader
				 * summing the stats: line would otherwise
				 * count every parse rejection twice
				 * (aggregate + class) and every jumbogram
				 * twice (frag_skips + jumbo_pass). Field
				 * names and values are unchanged and each
				 * name still appears exactly once in the
				 * output, so first-match readers (the
				 * suites' stat_field) are unaffected. */
				printf("stats-decomp: parse_errors ="
				       " parse_not_ip=%" PRIu64
				       " + parse_bounds=%" PRIu64
				       " + parse_unsupported=%" PRIu64
				       " + parse_unclassified=%" PRIu64 "\n",
				       sum.parse_not_ip, sum.parse_bounds,
				       sum.parse_unsupported,
				       sum.parse_unclassified);
				printf("stats-decomp: of frag_skips=%" PRIu64
				       ", jumbo_pass=%" PRIu64 " passed"
				       " entirely (A24); the remainder were"
				       " TTL-treated fragments\n",
				       sum.frag_skips, sum.jumbo_pass);
			}
			free(vals);
		}
		close(map_fd);
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Subcommand: watch ("not protected" surfacing, B-3g residual)        */
/*                                                                     */
/* B-3g's gate was satisfied at the status layer in Phase 1, with the  */
/* residual that nothing POLLS the status: a user who never runs the   */
/* status command never learns protection lapsed. cmd_watch is the     */
/* polling half. It emits ONE machine-readable line per poll, to       */
/* stdout and, with --out, to a status artifact written atomically     */
/* (tmp + fsync + rename) so a reader never sees a torn file. The      */
/* artifact always carries the LATEST poll; the exit code under        */
/* --interval is STICKY: any NOT_PROTECTED poll in the run       */
/* makes the run exit 5, so a transient lapse cannot be laundered      */
/* by a later recovery. The someguy-side UI is out of scope; this      */
/* artifact plus the exit code are the signal path, and the tests     */
/* assert on both. watch is read-only: it takes no lock and is not    */
/* refused by the latch, because reporting the latch is its job.      */
/*                                                                     */
/* Phase 2 (A41 ruling): "protected" grew past the Phase 1 checks.    */
/* eval_protection now also verifies that (a) the program the state   */
/* file records is alive, carries the recorded tag, and is actually   */
/* attached at TCX egress on the recorded interface (a detached       */
/* program with map and state intact is NOT protected); (b) the       */
/* attached program references the pinned bundle map itself, not     */
/* merely a map at the expected path (the A6 pattern); (c) the        */
/* bundle in the map agrees with the state file's recorded            */
/* profile/revision/digest high-water mark; and (d) a bundle whose   */
/* ts_policy is OFFSET has its ingress pairing link pinned. What     */
/* watch still does NOT verify (without --settings): the
 * coherence layer's sysctl and route state. EXT-AUDIT-2 lands
 * that verification as watch --settings: the settings file is
 * authenticated by recomputation (EXT-AUDIT-1, sharing the one
 * canonical serialization in rose_canonical.h), bound to the
 * active bundle's digest, and the live stack state (the five
 * sysctls, including ip_default_ttl, and every main-table
 * route's advmss) is compared against the values derived from
 * the authenticated content. A bundle that verifies while the
 * stack disagrees is DIVERGED (exit 6), never PROTECTED: that
 * is the state a half-landed rotation leaves, and naming it is
 * the release gate's job. */
/* ------------------------------------------------------------------ */

/* Rotate the active Rose bundle. The
 * new bundle is written to the STANDBY generation slot and
 * verified by read-back; only then does the active-generation
 * pointer flip, in a single map write. Flows pinned to the old
 * generation keep their personality to the end of their lives
 * (the egress and ingress programs resolve the pin per packet);
 * new flows adopt the new bundle at their SYN. The flip is the
 * commit point: before it, a failure leaves the running
 * configuration untouched; after it, state and journal record
 * the new bundle. A read-back failure on either write is the
 * UNCERTAIN path (latch), exactly as in apply. Identity comes
 * from the attach state only: rotation is not a place for
 * caller-supplied identity. The TS pairing, once present, is
 * NEVER detached by a rotation: flows pinned to an OFFSET
 * generation may still need it, and the pairing resolves offsets
 * per flow, so a KEEP active bundle costs nothing but the
 * program's presence. */
/* Check live sockets before reusing a generation slot.
 * The flow map holds pins for flows that have closed as well as
 * flows that are alive: a pin dies on RST or by LRU eviction, so
 * a graceful FIN close leaves a grave, and counting map entries
 * counts graves. Within a few rotations every target slot would
 * hold one and rotation would eventually stop. The kernel-side fix, FIN tracking
 * in the egress program, does not fit: rose_tc_egress verifies
 * at the 1M-instruction edge and every placement of the
 * bookkeeping pushed it over the limit (attach logs in the A51
 * record). So liveness is defined here, from the manager's own
 * socket table: a pin is LIVE iff a socket with its tuple
 * exists in /proc/net/tcp (or tcp6) in a state other than
 * TIME_WAIT. TIME_WAIT is dead: the flow is over, and the stack
 * itself forbids tuple reuse until it expires, so no reborn
 * flow can adopt the grave inside the window the refusal
 * protects. The check is race-safe in the direction that
 * matters: the target slot is INACTIVE, so no new pin to it can
 * be created while the check runs; pins to it can only retire.
 * Recorded limits: the table read is the MANAGER's network
 * namespace, which is the shaped host's own table on the host
 * form of Rose. On a gateway form, forwarded flows have no
 * local sockets and every pin would read dead; the kernel-side
 * tracker is owed there, and the tail-call split that gives
 * the egress program verifier headroom is the recorded route
 * (rose_abi.h). An unreadable (or overflowing) table fails
 * closed: every pin counts as live. */
static int cmd_rotate(const char *bundle_path, const char *pin_dir,
		      int allow_regression, int override,
		      const char *reason)
{
	struct rose_bundle bundle;
	struct rose_state st;
	uint32_t expect_ids[7];
	char pin_path[1024];
	char err[192];
	__u32 zero = 0, active = 0, target, readback_gen;
	int map_fd = -1, active_fd = -1, aux_fd = -1;
	int rc;
	/* Provenance: see cmd_apply. */
	char prov_mode[24], prov_slice[65], prov_suffix[1024];
	int prov_have = 0;

	if (context_guard() != 0)
		return 1;
	capability_posture();
	if (ensure_pin_dir_private(pin_dir) != 0)
		return 1;
	if (load_bundle_file(bundle_path, &bundle) != 0)
		return 1;
	state_load(&st);
	/* the state gate runs before the identity the state
	 * carries is trusted. */
	{
		int gate_rc = state_refuse_untrusted("rotate", &st);

		if (gate_rc != 0)
			return gate_rc;
	}
	if (!st.present || !st.prog_id || !st.prog_tag[0]) {
		fprintf(stderr, "rose_manager: rotate requires attach "
				"state with program identity; refusing\n");
		return 1;
	}
	{
		char boot[64];

		read_boot_id(boot, sizeof(boot));
		if (strcmp(boot, st.boot_id) != 0) {
			fprintf(stderr, "rose_manager: attach state is "
					"from a previous boot; re-run "
					"load-attach\n");
			return 1;
		}
	}
	if (state_check_bundle(&st, &bundle, allow_regression, err,
			       sizeof(err)) != 0) {
		fprintf(stderr, "rose_manager: %s\n", err);
		return 1;
	}
	/* Provenance gate: as in apply.
	 * Placed before the liveness reads: the identity posture
	 * of the incoming bundle is judged before the rotation
	 * machinery is touched. */
	prov_have = settings_provenance(bundle_path, &bundle,
					prov_mode, sizeof(prov_mode),
					prov_slice, sizeof(prov_slice));
	if (provenance_gate("rotate", &bundle,
			    prov_have ? prov_mode : NULL,
			    prov_have ? prov_slice : NULL,
			    override, reason,
			    prov_suffix, sizeof(prov_suffix)) != 0)
		return 1;
	state_record_provenance(&st, &bundle,
				prov_have ? prov_mode : NULL,
				prov_have ? prov_slice : NULL);

	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_BUNDLE_MAP_NAME);
	map_fd = bpf_obj_get(pin_path);
	if (map_fd < 0) {
		fprintf(stderr, "rose_manager: cannot open pinned map "
				"%s: %s\n", pin_path, strerror(errno));
		return 2;
	}
	if (verify_bundle_map_abi(map_fd, &expect_ids[0]) != 0)
		goto fail;
	{
		static const char *const names[6] = {
			ROSE_STATS_MAP_NAME, ROSE_SCRATCH_MAP_NAME,
			ROSE_FLOW_MAP_NAME, ROSE_FLOW_SCRATCH_MAP_NAME,
			ROSE_ACTIVE_MAP_NAME, ROSE_CFG_MAP_NAME
		};
		int i;

		for (i = 0; i < 6; i++) {
			snprintf(pin_path, sizeof(pin_path), "%s/%s",
				 pin_dir, names[i]);
			aux_fd = bpf_obj_get(pin_path);
			if (aux_fd < 0 ||
			    map_id_of(aux_fd, &expect_ids[1 + i]) != 0)
				goto fail;
			if (i == 4) {
				if (bpf_map_lookup_elem(aux_fd, &zero,
							&active) != 0 ||
				    active >= ROSE_GENERATIONS)
					goto fail;
				/* keep the active map fd for the flip */
				active_fd = aux_fd;
				aux_fd = -1;
				continue;
			}
			close(aux_fd);
			aux_fd = -1;
		}
	}
	if (verify_prog_binding(st.prog_id, st.prog_tag, expect_ids,
				7) != 0)
		goto fail;
	printf("identity: prog %u (tag verified) bound to full map set "
	       "{%u,%u,%u,%u,%u,%u,%u}\n", st.prog_id, expect_ids[0],
	       expect_ids[1], expect_ids[2], expect_ids[3],
	       expect_ids[4], expect_ids[5], expect_ids[6]);
	target = 1 - active;
	/* never recycle a generation slot that live flows are
	 * pinned to. A pin names a slot; overwriting the standby
	 * slot while flows still point at it reopens the A15
	 * channel-1 discontinuity for exactly the flows pinning
	 * exists to protect (any flow outliving two rotation
	 * intervals). Count live pins for the target slot and
	 * REFUSE, with a named state and no effect, when any exist:
	 * the operator answer is to wait for the flows to end,
	 * never silent recycling. Generation refcounting would let
	 * the rotation proceed while keeping the old bundle alive;
	 * it is the known stronger design, recorded in rose_abi.h,
	 * and is deliberately not what this does. */
	{
		int flow_fd;
		struct rose_flow_key fk, fnext;
		struct rose_flow_val fv;
		struct rose_sock_entry *tab4, *tab6;
		unsigned int pins = 0, live = 0;
		int n4, n6, table_ok = 1;

		tab4 = calloc(ROSE_MAX_SOCKETS, sizeof(*tab4));
		tab6 = calloc(ROSE_MAX_SOCKETS, sizeof(*tab6));
		if (!tab4 || !tab6) {
			free(tab4);
			free(tab6);
			goto fail;
		}
		n4 = rose_load_sockets(4, tab4, ROSE_MAX_SOCKETS);
		n6 = rose_load_sockets(6, tab6, ROSE_MAX_SOCKETS);
		table_ok = n4 >= 0 && n6 >= 0;
		snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
			 ROSE_FLOW_MAP_NAME);
		flow_fd = bpf_obj_get(pin_path);
		if (flow_fd < 0) {
			free(tab4);
			free(tab6);
			goto fail;
		}
		/* Concurrent eviction can restart a map walk at the first key.
		 * Refuse a partial snapshot rather than looping or recycling blindly. */
		unsigned int visited = 0;
		int scan_error = 0;
		while (bpf_map_get_next_key(flow_fd, visited ? &fk : NULL, &fnext) == 0) {
			if (++visited > 32768) {
				scan_error = EAGAIN;
				break;
			}
			if (bpf_map_lookup_elem(flow_fd, &fnext, &fv) != 0) {
				scan_error = errno;
				break;
			}
			if (fv.generation == target) {
				pins++;
				if (!table_ok || rose_pin_is_live(&fnext, tab4, n4, tab6, n6))
					live++;
			}
			fk = fnext;
		}
		if (!scan_error && errno != ENOENT)
			scan_error = errno;
		close(flow_fd);
		free(tab4);
		free(tab6);
		if (scan_error) {
			fprintf(stderr, "rose_manager: incomplete flow snapshot: %s; retry rotation\n",
				strerror(scan_error));
			rc = 2;
			goto out;
		}
		if (live > 0) {
			fprintf(stderr, "rose_manager: rotate refused: "
				"state=ROTATE_BLOCKED_PINS gen=%u "
				"live_pins=%u pins=%u (flows pinned to "
				"the target generation are still live; "
				"no effect, A51)\n", target, live, pins);
			journal_log("refused rotate: ROTATE_BLOCKED_PINS "
				    "gen=%u live_pins=%u pins=%u "
				    "revision=%u", target, live, pins,
				    bundle.profile_revision);
			rc = 2;
			goto out;
		}
	}
	{
		char digest_hex[33];
		char rotate_extra[1200];

		hex_encode(bundle.profile_digest, 16, digest_hex);
		snprintf(rotate_extra, sizeof(rotate_extra), "%s%s",
			 allow_regression ?
				" (operator regression override)" : "",
			 prov_suffix);
		if (journal_log("intent rotate profile=%u revision=%u "
				"epoch=%llu digest=%s from_gen=%u to_gen=%u%s",
				bundle.profile_id,
				bundle.profile_revision,
				(unsigned long long)bundle.profile_epoch,
				digest_hex, active, target,
				rotate_extra) != 0) {
			fprintf(stderr, "rose_manager: journal intent "
					"write failed; aborting before "
					"effect (fail closed, A8)\n");
			goto fail;
		}
	}
	/* An OFFSET rotation needs the pairing live BEFORE the flip
	 * (same rule as A39's apply reconcile, except a rotation
	 * never removes it afterwards). */
	if (bundle.ts_policy == ROSE_TS_OFFSET) {
		char lpath[1024];
		struct stat lst;

		snprintf(lpath, sizeof(lpath), "%s/%s", pin_dir,
			 ROSE_TS_LINK_NAME);
		if (stat(lpath, &lst) == 0) {
			/* an existing pin used to satisfy this
			 * check by existing. Verify the pairing
			 * live (program name + bound to this
			 * attach's bundle map); a stale pin from a
			 * previous attach refuses the flip. */
			if (verify_ts_pairing_live(lpath,
						   expect_ids[0]) != 0) {
				fprintf(stderr, "rose_manager: rotate: "
						"TS pairing is not live "
						"for this attach; refusing "
						"the flip (A56)\n");
				goto fail;
			}
		}
		if (stat(lpath, &lst) != 0) {
			int ifindex;

			if (!st.obj_path[0]) {
				fprintf(stderr, "rose_manager: rotate "
						"to an OFFSET bundle needs "
						"the TS pairing, but the "
						"attach state records no "
						"object path; re-attach once "
						"to record it (A39)\n");
				goto fail;
			}
			ifindex = (int)if_nametoindex(st.iface);
			if (ifindex <= 0 ||
			    attach_ts_ingress(st.obj_path, st.iface,
					      ifindex, pin_dir,
					      map_fd) != 0) {
				fprintf(stderr, "rose_manager: rotate: "
						"TS pairing attach failed; "
						"refusing an unpaired "
						"offset\n");
				goto fail;
			}
			printf("rotate: TS pairing attached before the "
			       "flip\n");
		}
	}
	/* Standby write, verified, THEN the flip. */
	rc = write_bundle_verified(map_fd, target, &bundle);
	if (rc == -2) {
		rc = 3;
		goto out;
	}
	if (rc != 0)
		goto fail;
	{
		int flip_ok = bpf_map_update_elem(active_fd, &zero,
						  &target, BPF_ANY) == 0 &&
			      bpf_map_lookup_elem(active_fd, &zero,
						  &readback_gen) == 0;

#ifdef ROSE_FAULT_INJECT_READBACK
		/* TEST-ONLY BUILD (make fault-manager): when the
		 * environment variable ROSE_FAULT_FLIP is set, corrupt
		 * the active-generation readback copy so the comparison
		 * below fails and the REAL flip-latch branch executes.
		 * Checker pass 6 recorded that this branch was the one
		 * piece of cmd_rotate verified at source level only,
		 * because a genuine flip-readback failure cannot be
		 * induced from outside the manager; this hook retires
		 * that limitation, same pattern as the bundle-readback
		 * hook in write_bundle_verified (ROSE_FAULT_READBACK).
		 * The production binary is never built with this
		 * define. */
		if (flip_ok && getenv("ROSE_FAULT_FLIP")) {
			fprintf(stderr, "rose_manager: FAULT INJECTION "
				"(test build): corrupting flip readback "
				"copy\n");
			readback_gen = target + 1;
		}
#endif
		if (!flip_ok || readback_gen != target) {
		fprintf(stderr, "UNCERTAIN: generation flip to %u could "
				"not be verified. No retry (uncertainty "
				"latch).\n", target);
		journal_log("UNCERTAIN: generation flip unverified "
			    "(revision=%u target=%u)",
			    bundle.profile_revision, target);
		latch_set("generation flip unverified after rotate");
		rc = 3;
		goto out;
		}
	}
	/* 2-R1: the receipt is journaled BEFORE the state
	 * save, mirroring cmd_apply's order exactly. The
	 * receipt attests the standby write and the flip,
	 * both verified by readback above; it claims nothing
	 * about the save, whose outcome the save's own lines
	 * record (silence on success, the A55 UNCERTAIN line
	 * on failure). The pre-2-R1 order (save first, receipt
	 * after) left a verified flip with NO receipt when
	 * its save failed: the journal under-recorded a
	 * kernel truth, and the cross-check's save-failure
	 * correction had no receipt to cancel for rotate, so
	 * its revision-only lowering reached verified writes
	 * it had no business touching. The crash window the
	 * order opens (receipt journaled, crash before the
	 * save lands, journal ahead of the state, the gate
	 * refusing) is the identical window cmd_apply has
	 * always had, with the identical conservative
	 * refusal; A27's record accepts that signature
	 * explicitly. The latch is untouched by the order:
	 * it is set by the failure branch below in both. */
	{
		char rotate_extra[1200];

		snprintf(rotate_extra, sizeof(rotate_extra), "%s%s",
			 allow_regression ?
				" (operator regression override)" : "",
			 prov_suffix);
		journal_log("receipt rotate profile=%u revision=%u "
			    "epoch=%llu gen=%u verified%s",
			    bundle.profile_id, bundle.profile_revision,
			    (unsigned long long)bundle.profile_epoch,
			    target, rotate_extra);
	}
	journal_nonstock_ttl(&bundle, "rotate");
	if (state_save(&st) != 0) {
		/* the flip is verified in the map but the
		 * RECORD of it (including the advanced epoch)
		 * failed to persist. UNCERTAIN, latch-worthy,
		 * same as an unverifiable flip: there is one
		 * philosophy for a record that cannot be trusted. */
		fprintf(stderr, "UNCERTAIN: state save failed after "
			"verified rotate (profile_id=%u revision=%u "
			"epoch=%llu). No retry (uncertainty latch).\n",
			bundle.profile_id, bundle.profile_revision,
			(unsigned long long)bundle.profile_epoch);
		journal_log("UNCERTAIN: state save failed after verified rotate "
			    "(profile_id=%u revision=%u epoch=%llu)",
			    bundle.profile_id, bundle.profile_revision,
			    (unsigned long long)bundle.profile_epoch);
		latch_set("state save failed after verified rotate");
		rc = 3;
		goto out;
	}
	/* the verified flip OPENS the rotation-coherence
	 * window: until watch --settings verifies the new
	 * generation's coherence and rose_rotate.sh closes the
	 * window, the standby generation's value still classifies
	 * default (that is what lets a pre-flip stack-stamped
	 * packet leave coherently). A failed window-open on a
	 * valid cfg is journaled loudly; the flip itself stands
	 * (it was verified), and the window stays in its prior
	 * state rather than a guessed one. */
	if (cfg_set_rot_window(pin_dir, 1) == -1) {
		fprintf(stderr, "rose_manager: rotate: WARNING: flip "
			"verified but the rotation window could not be "
			"opened in the attach config\n");
		journal_log("rotate: WARNING: rotation window open "
			    "failed after verified flip (revision=%u) "
			    "(A74)", bundle.profile_revision);
	}
	printf("rotated: generation %u -> %u\n", active, target);
	print_bundle_summary("bundle_rotated", &bundle);
	rc = 0;
out:
	if (active_fd >= 0)
		close(active_fd);
	if (map_fd >= 0)
		close(map_fd);
	return rc;
fail:
	if (aux_fd >= 0)
		close(aux_fd);
	if (active_fd >= 0)
		close(active_fd);
	if (map_fd >= 0)
		close(map_fd);
	return 2;
}

#define ROSE_WATCH_NOT_PROTECTED 5

static int eval_protection(const char *pin_dir, char *line, size_t len,
			   uint8_t *digest_out)
{
	char pin_path[1024];
	struct rose_bundle b;
	struct rose_state st;
	__u32 key = 0;
	uint32_t bundle_map_id = 0;
	int map_fd;

	if (latch_is_set()) {
		snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
			 "reason=uncertain-latch");
		return 0;
	}
	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_BUNDLE_MAP_NAME);
	map_fd = bpf_obj_get(pin_path);
	if (map_fd < 0) {
		snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
			 "reason=no-bundle-map");
		return 0;
	}
	{
		struct bpf_map_info minfo;
		__u32 mlen = sizeof(minfo);

		memset(&minfo, 0, sizeof(minfo));
		if (bpf_obj_get_info_by_fd(map_fd, &minfo, &mlen) == 0)
			bundle_map_id = minfo.id;
	}
	/* Protection is a property of the ACTIVE generation's
	 * bundle; slot 0 is history once a rotation lands. */
	if (read_active_gen(pin_dir, &key) != 0) {
		close(map_fd);
		snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
			 "reason=bundle-map-read-failed");
		return 0;
	}
	if (bpf_map_lookup_elem(map_fd, &key, &b) != 0) {
		close(map_fd);
		snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
			 "reason=bundle-map-read-failed");
		return 0;
	}
	close(map_fd);
	if (b.magic != ROSE_MAGIC ||
	    b.abi_version != ROSE_ABI_VERSION ||
	    !(b.flags & ROSE_BUNDLE_F_VALID)) {
		snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
			 "reason=bundle-invalid");
		return 0;
	}
	if (digest_out)
		memcpy(digest_out, b.profile_digest, 16);
	state_load(&st);
	if (!st.present) {
		snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
			 "reason=attached-but-stateless");
		return 0;
	}
	/* A41(c): the bundle in the map must agree with the state
	 * file's high-water mark for its profile. Presence is not
	 * enough (the A27 class): a map written behind the manager's
	 * back holds whatever its writer chose, and the state file
	 * is the record of what the manager actually applied. */
	{
		int k, found = 0;

		for (k = 0; k < st.nprof; k++)
			if (st.prof_id[k] == b.profile_id) {
				found = 1;
				break;
			}
		if (!found || st.prof_rev[k] != b.profile_revision ||
		    memcmp(st.prof_digest[k], b.profile_digest, 16) != 0) {
			snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
				 "reason=bundle-state-mismatch");
			return 0;
		}
	}
	/* A41(a)+(b): the recorded program must be alive with the
	 * recorded tag, attached at TCX egress on the recorded
	 * interface, and must reference THIS pinned bundle map. */
	{
		struct bpf_prog_info info;
		uint32_t ids[16], count = 0, *mids = NULL;
		__u32 ilen;
		int pfd, i, attached = 0, referenced = 0;

		if (!st.has_tag ||
		    prog_info_by_id(st.prog_id, &info) != 0 ||
		    memcmp(info.tag, st.prog_tag, 8) != 0) {
			snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
				 "reason=no-attached-program");
			return 0;
		}
		if (!st.iface[0] ||
		    tcx_query_progs((int)if_nametoindex(st.iface), ids,
				    16, &count, NULL) != 0) {
			snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
				 "reason=no-attached-program");
			return 0;
		}
		for (i = 0; i < (int)count && i < 16; i++)
			if (ids[i] == st.prog_id)
				attached = 1;
		if (!attached) {
			snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
				 "reason=no-attached-program");
			return 0;
		}
		pfd = bpf_prog_get_fd_by_id(st.prog_id);
		if (pfd >= 0) {
			mids = calloc(info.nr_map_ids ? info.nr_map_ids : 1,
				      sizeof(uint32_t));
			if (mids) {
				memset(&info, 0, sizeof(info));
				info.nr_map_ids = ROSE_MAX_PROG_MAPS;
				info.map_ids = (uint64_t)(uintptr_t)mids;
				ilen = sizeof(info);
				if (bpf_obj_get_info_by_fd(pfd, &info,
							   &ilen) == 0)
					for (i = 0;
					     i < (int)info.nr_map_ids;
					     i++)
						if (mids[i] ==
						    bundle_map_id)
							referenced = 1;
				free(mids);
			}
			close(pfd);
		}
		if (!bundle_map_id || !referenced) {
			snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
				 "reason=bundle-map-not-referenced");
			return 0;
		}
	}
	/* A41(d): an OFFSET bundle without its ingress pairing is
	 * the state load-attach refuses to create; an apply or an
	 * operator removing the pin must not recreate it silently. */
	if (b.ts_policy == ROSE_TS_OFFSET) {
		int lfd;

		snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
			 ROSE_TS_LINK_NAME);
		lfd = bpf_obj_get(pin_path);
		if (lfd < 0) {
			snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
				 "reason=ts-pairing-missing");
			return 0;
		}
		close(lfd);
	}
	/* when the state records a native, the per-attach
	 * config in the kernel is the membership's foundation.
	 * If the cfg pin is missing or invalid, the data path is
	 * running the no-native fallback (stamp everything but
	 * 255: the confirmed decision inverted) while every
	 * other check in this function passes. That state is
	 * named, not protected. Deliberately LAST of the failure
	 * checks: the A41 diagnoses (bundle/state disagreement,
	 * unreferenced map, missing program, missing pairing)
	 * are more specific and keep their precedence; this one
	 * fires when the binding is otherwise healthy. */
	if (st.native_v4 >= 0 || st.native_v6 >= 0) {
		struct rose_attach_cfg cfg;

		if (read_cfg_pin(pin_dir, &cfg) != 0) {
			snprintf(line, len, "ROSE_PROTECTION=NOT_PROTECTED "
				 "reason=cfg-missing-or-invalid");
			return 0;
		}
	}
	{
		char dhex[33];
		const char *prov = NULL;
		int k;

		hex_encode(b.profile_digest, 16, dhex);
		/* Provenance rides the verdict line when the state
		 * entry for exactly this bundle carries it
		 *: watch is where a mixed
		 * record must be visible, not only journaled. The
		 * field is appended after digest=, so the existing
		 * digest extraction in the coherence and rotation
		 * paths is unaffected. */
		for (k = 0; k < st.nprof; k++)
			if (st.prof_id[k] == b.profile_id &&
			    st.prof_rev[k] == b.profile_revision &&
			    st.prof_epoch[k] == b.profile_epoch &&
			    memcmp(st.prof_digest[k], b.profile_digest,
				   16) == 0 &&
			    st.prof_prov[k][0]) {
				prov = st.prof_prov[k];
				break;
			}
		/* Stale-interface trap: a verified attach on a
		 * DOWN interface protects nothing, whatever the
		 * binding checks above proved. That state is
		 * named NOT_PROTECTED, never PROTECTED. An up
		 * interface the main-table default route does
		 * not take keeps its verdict but carries the
		 * agreement fields, so a reader can see the
		 * qualification: policy-routed chassis (the
		 * Docker bump, tunnels) carry traffic this
		 * check cannot see, and their PROTECTED must
		 * not be false-failed for it. */
		{
			struct iface_carry carry;
			const char *carrying;
			size_t used;

			iface_carry_check(st.iface, &carry);
			if (carry.exists && !carry.up) {
				snprintf(line, len,
					 "ROSE_PROTECTION=NOT_PROTECTED "
					 "reason=attach-iface-down "
					 "iface=%s "
					 "default_route_dev=%s",
					 st.iface, carry.default_dev);
				return 0;
			}
			if (!carry.routes_read)
				carrying = "unknown";
			else if (!carry.has_default)
				carrying = "no-default-route";
			else if (carry.default_via_iface)
				carrying = "match";
			else
				carrying = "mismatch";
			if (prov)
				snprintf(line, len,
					 "ROSE_PROTECTION=PROTECTED "
					 "profile_id=%u revision=%u "
					 "digest=%s provenance=%s",
					 b.profile_id,
					 b.profile_revision, dhex,
					 prov);
			else
				snprintf(line, len,
					 "ROSE_PROTECTION=PROTECTED "
					 "profile_id=%u revision=%u "
					 "digest=%s",
					 b.profile_id,
					 b.profile_revision, dhex);
			used = strlen(line);
			if (used < len)
				snprintf(line + used, len - used,
					 " iface=%s "
					 "default_route_dev=%s "
					 "carrying=%s",
					 st.iface, carry.default_dev,
					 carrying);
		}
	}
	return 1;
}

static int watch_write_artifact(const char *out_path, const char *line)
{
	char tmp[1088];
	int fd;

	snprintf(tmp, sizeof(tmp), "%s.tmp", out_path);
	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		return -1;
	if (dprintf(fd, "%s\n", line) < 0 || fsync(fd) != 0) {
		close(fd);
		return -1;
	}
	close(fd);
	if (rename(tmp, out_path) != 0)
		return -1;
	return 0;
}

#define ROSE_WATCH_DIVERGED 6

/* ------------------------------------------------------------------ */
/* watch --settings: coherence-state verification        */
/*                                                                     */
/* The bundle layer can verify while the STACK disagrees: that is      */
/* the state a half-landed rotation leaves (bundle flipped,            */
/* sysctls landed, route writes failed), and before this check         */
/* nothing named it. Given a settings file, watch now:                 */
/*   1. authenticates the file by RECOMPUTATION (the EXT-AUDIT-1       */
/*      mechanism: canonical fields out of the file, digest            */
/*      recomputed via the one shared serialization in                 */
/*      rose_canonical.h, printed digest treated as a claim);          */
/*   2. binds it to the ACTIVE bundle (recomputed digest's first       */
/*      16 bytes must equal the bundle's recorded digest);             */
/*   3. checks every printed applied line against the derivation       */
/*      from the authenticated fields;                                 */
/*   4. compares the LIVE stack state (the five sysctls, read in       */
/*      the caller's network namespace, and the advmss of every        */
/*      route in the coherence route set, read over netlink)           */
/*      against the derived values. The route set is scoped to         */
/*      the attach interface (route-set scoping): foreign routes       */
/*      are not coherence state and are never read as divergence.      */
/*      Link-local destinations are out of the set too.          */
/* Any failure is DIVERGED (exit 6), never PROTECTED. The line           */
/* parser and the digest-critical SERIALIZATION are both shared          */
/* through rose_canonical.h: the two readers of the settings       */
/* format are one reader, so they cannot drift apart.                     */
/* A65's recorded-native comparison is not part of this check: no        */
/* recorded native exists until the traceroute batch's R2 lands.         */
/* ------------------------------------------------------------------ */

/* the settings parser (struct set_kv, set_get/set_long/
 * set_ull, the file and buffer parsers) lives in rose_canonical.h,
 * shared with rose_gen; the private copies that drifted apart on
 * CRLF handling are deleted. */

static int read_sysctl_long(const char *path, long *out)
{
	FILE *f = fopen(path, "r");
	char buf[64], *end;

	if (!f)
		return -1;
	if (!fgets(buf, sizeof(buf), f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	*out = strtol(buf, &end, 10);
	return (end != buf) ? 0 : -1;
}

/* The coherence route set (route-set scoping, checker Residual 1
 * closure): every main-table route of the family whose egress
 * device is the ATTACH interface (oif_want; a multipath route is
 * in the set when any of its nexthops egresses there) must carry
 * advmss == expected (cohere clamps exactly this set; a scoped
 * route missed or later replaced without the clamp is exactly
 * the divergence this catches). Foreign routes are not coherence
 * state: other actors' bridges and devices are never verified,
 * so their churn cannot read as Rose divergence (the wlan0
 * rehearsal: Docker's linkdown bridge route sat in the old
 * whole-table set). Apply (rose_cohere.sh) computes the same set
 * from the same source, the iface recorded in the manager state,
 * so the two can never disagree about membership.
 *
 * link-local destinations are OUT of the set in both
 * halves: fe80::/10 (v6) and 169.254.0.0/16 (v4). Cohere never
 * stamps them and this check never verifies them, so their
 * churn cannot read as divergence either. Grounds: these
 * routes are kernel-managed (the fe80::/64 on every interface
 * is addrconf's own, held on the kernel's terms; a stamp
 * applied to it does not reliably read back, and the route is
 * recreated independently of anything Rose does), and advmss
 * buys nothing on-link, where the peer is reached directly.
 * Before A95 the packaged boot's final verification read
 * DIVERGED on a stock WSL adapter for exactly this route.
 * Returns 0
 * when all scoped routes agree (or the set is empty), 1 on the
 * first mismatch with detail filled, -1 when the routes cannot
 * be read. */
static int route_advmss_check(int family, long expected, int oif_want,
			      char *detail, size_t dlen)
{
	struct {
		struct nlmsghdr nlh;
		struct rtgenmsg gen;
	} req;
	char buf[32768];
	int fd, rc = 0, done = 0;

	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
	if (fd < 0)
		return -1;
	memset(&req, 0, sizeof(req));
	req.nlh.nlmsg_len = sizeof(req);
	req.nlh.nlmsg_type = RTM_GETROUTE;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nlh.nlmsg_seq = 1;
	req.gen.rtgen_family = (unsigned char)family;
	if (send(fd, &req, sizeof(req), 0) < 0) {
		close(fd);
		return -1;
	}
	while (!done) {
		struct nlmsghdr *nlh;
		ssize_t got = recv(fd, buf, sizeof(buf), 0);

		if (got <= 0) {
			close(fd);
			return -1;
		}
		for (nlh = (struct nlmsghdr *)buf;
		     NLMSG_OK(nlh, (unsigned int)got);
		     nlh = NLMSG_NEXT(nlh, got)) {
			struct rtmsg *r;
			struct rtattr *a;
			int alen;
			long advmss = -1;
			int linklocal = 0;
			char dst[64] = "default";

			if (nlh->nlmsg_type == NLMSG_DONE) {
				done = 1;
				break;
			}
			if (nlh->nlmsg_type == NLMSG_ERROR) {
				close(fd);
				return -1;
			}
			if (nlh->nlmsg_type != RTM_NEWROUTE)
				continue;
			r = (struct rtmsg *)NLMSG_DATA(nlh);
			if (r->rtm_table != RT_TABLE_MAIN)
				continue;
			a = RTM_RTA(r);
			alen = RTM_PAYLOAD(nlh);
			{
				/* Route-set scoping: attribute the
				 * route to an egress device before
				 * its advmss means anything here.
				 * RTA_OIF names it directly; a
				 * multipath route belongs to the set
				 * when any nexthop egresses via the
				 * attach interface. A route with
				 * neither cannot be attributed to
				 * the attach device and is foreign
				 * by the only evidence available. */
				int scoped = 0;
				struct rtattr *b = a;
				int blen = alen;

				for (; RTA_OK(b, blen);
				     b = RTA_NEXT(b, blen)) {
					if (b->rta_type == RTA_OIF &&
					    *(uint32_t *)RTA_DATA(b) ==
					    (uint32_t)oif_want)
						scoped = 1;
					if (b->rta_type == RTA_MULTIPATH) {
						struct rtnexthop *nh =
							RTA_DATA(b);
						int nlen = RTA_PAYLOAD(b);

						for (; RTNH_OK(nh, nlen);
						     nh = RTNH_NEXT(nh)) {
							if (nh->rtnh_ifindex ==
							    oif_want)
								scoped = 1;
						}
					}
				}
				if (!scoped)
					continue;
			}
			for (; RTA_OK(a, alen);
			     a = RTA_NEXT(a, alen)) {
				if (a->rta_type == RTA_DST) {
					const uint8_t *db = RTA_DATA(a);

					inet_ntop(family, RTA_DATA(a),
						  dst, sizeof(dst));
					/* classify the destination.
					 * Link-local destinations are
					 * out of the set (see the header
					 * at this function): fe80::/10
					 * for v6, 169.254.0.0/16 for v4.
					 * A default route (dst_len 0)
					 * is never link-local. */
					if (r->rtm_dst_len > 0 &&
					    RTA_PAYLOAD(a) >= 2) {
						if (family == AF_INET &&
						    db[0] == 169 && db[1] == 254)
							linklocal = 1;
						if (family == AF_INET6 &&
						    db[0] == 0xfe &&
						    (db[1] & 0xc0) == 0x80)
							linklocal = 1;
					}
				}
				if (a->rta_type == RTA_METRICS) {
					struct rtattr *m = RTA_DATA(a);
					int mlen = RTA_PAYLOAD(a);

					for (; RTA_OK(m, mlen);
					     m = RTA_NEXT(m, mlen))
						if (m->rta_type ==
						    RTAX_ADVMSS)
							advmss =
							    *(uint32_t *)
							    RTA_DATA(m);
				}
			}
			if (!linklocal && advmss != expected) {
				snprintf(detail, dlen,
					 "route %s advmss=%ld "
					 "expected=%ld", dst, advmss,
					 expected);
				rc = 1;
				done = 1;
				break;
			}
		}
	}
	close(fd);
	return rc;
}

/* The attach interface's ifindex in the caller's namespace,
 * from the iface recorded in the manager state at load-attach
 * (the same record cohere scopes its apply set from). -1 when
 * no attach iface is recorded or it does not resolve here: the
 * coherence route set is then indeterminate, which the caller
 * reports as unreadable rather than verifying the wrong set. */
static int attach_ifindex_from_state(void)
{
	struct rose_state st;

	state_load(&st);
	if (!st.present || !st.iface[0])
		return -1;
	return (int)if_nametoindex(st.iface);
}

/* Returns 1 when the live stack state matches the authenticated
 * settings, 0 with a DIVERGED line filled otherwise. */
static int eval_coherence(const char *settings_path,
			  const uint8_t bundle_digest[16],
			  const char *pin_dir,
			  char *line, size_t len)
{
	static struct set_kv kvs[128];
	static const char hexd[] = "0123456789abcdef";
	struct rose_canon_fields f;
	struct rose_applied ap;
	const char *claim;
	char canon[2048], hex[65], detail[256];
	uint8_t dig[32];
	int n, i;
	long v;
	unsigned long long uv;

	n = rose_parse_settings_file(settings_path, kvs, 128);
	if (n < 0) {
		snprintf(line, len, "ROSE_PROTECTION=DIVERGED "
			 "reason=settings-unreadable");
		return 0;
	}
	claim = set_get(kvs, n, "meta.content_digest_sha256");
	if (!claim || strlen(claim) != 64) {
		snprintf(line, len, "ROSE_PROTECTION=DIVERGED "
			 "reason=settings-unauthenticated "
			 "detail=no-printed-digest");
		return 0;
	}
	memset(&f, 0, sizeof(f));
#define DIVERGED_UNAUTH(key) do { \
		snprintf(line, len, "ROSE_PROTECTION=DIVERGED " \
			 "reason=settings-unauthenticated " \
			 "detail=missing-or-invalid-" key); \
		return 0; } while (0)
#define NEED_U32(field, key) do { \
		if (set_long(kvs, n, key, &v) != 0 || v < 0 || \
		    v > 4294967295L) \
			DIVERGED_UNAUTH(key); \
		f.field = (uint32_t)v; } while (0)
#define NEED_LONG(field, key) do { \
		if (set_long(kvs, n, key, &v) != 0) \
			DIVERGED_UNAUTH(key); \
		f.field = v; } while (0)
	NEED_U32(profile_id, "canon.profile_id");
	NEED_U32(revision, "canon.revision");
	if (set_ull(kvs, n, "canon.epoch", &uv) != 0)
		DIVERGED_UNAUTH("canon.epoch");
	f.epoch = uv;
	NEED_U32(ttl_v4, "canon.ttl_v4");
	NEED_U32(hop_limit_v6, "canon.hop_limit_v6");
	NEED_U32(window, "canon.window");
	NEED_U32(mss_v4, "canon.mss_v4");
	NEED_U32(mss_v6, "canon.mss_v6");
	NEED_U32(wscale, "canon.wscale");
	{
		const char *o = set_get(kvs, n, "canon.options");
		const char *d = set_get(kvs, n, "canon.df_ipid");
		const char *t = set_get(kvs, n, "canon.ts_policy");

		if (!o)
			DIVERGED_UNAUTH("canon.options");
		snprintf(f.options, sizeof(f.options), "%s", o);
		if (!d)
			DIVERGED_UNAUTH("canon.df_ipid");
		if (strcmp(d, "keep") == 0)
			f.df_ipid_zero = 0;
		else if (strcmp(d, "df_set_ipid_zero") == 0)
			f.df_ipid_zero = 1;
		else
			DIVERGED_UNAUTH("canon.df_ipid");
		if (!t)
			DIVERGED_UNAUTH("canon.ts_policy");
		if (strcmp(t, "keep") == 0)
			f.ts_offset_policy = 0;
		else if (strcmp(t, "offset") == 0)
			f.ts_offset_policy = 1;
		else
			DIVERGED_UNAUTH("canon.ts_policy");
	}
	if (set_long(kvs, n, "canon.ts_offset", &v) != 0)
		DIVERGED_UNAUTH("canon.ts_offset");
	f.ts_offset = (int32_t)v;
	NEED_LONG(st_timestamps, "canon.stack.timestamps");
	NEED_LONG(st_window_scaling, "canon.stack.window_scaling");
	NEED_LONG(st_sack, "canon.stack.sack");
	NEED_LONG(st_ecn, "canon.stack.ecn");
	NEED_LONG(st_default_ttl, "canon.stack.default_ttl");
	NEED_LONG(st_rwnd_init, "canon.stack.rwnd_init");
	NEED_LONG(st_window_clamp, "canon.stack.window_clamp");
	NEED_LONG(st_advmss_v4, "canon.stack.route_advmss_v4");
	NEED_LONG(st_advmss_v6, "canon.stack.route_advmss_v6");
#undef NEED_U32
#undef NEED_LONG

	/* Form v5: the provenance meta lines are required and
	 * filled verbatim from the file (the mode is a digest
	 * input; the slice hash is recorded provenance, not
	 * digested). A file without them was not written by a
	 * v5 generator and cannot authenticate. */
	{
		const char *dm = set_get(kvs, n, "meta.derivation_mode");
		const char *ss = set_get(kvs, n, "meta.slice_sha256");
		const char *dv = set_get(kvs, n,
					"meta.derivation_version");

		if (!dm)
			DIVERGED_UNAUTH("meta.derivation_mode");
		snprintf(f.derivation_mode, sizeof(f.derivation_mode),
			 "%s", dm);
		if (!ss)
			DIVERGED_UNAUTH("meta.slice_sha256");
		snprintf(f.slice_sha256, sizeof(f.slice_sha256),
			 "%s", ss);
		if (!dv || strcmp(dv, "v1") != 0)
			DIVERGED_UNAUTH("meta.derivation_version");
	}

	rose_canonical_serialize(&f, canon, sizeof(canon));
	rose_sha256((const uint8_t *)canon, strlen(canon), dig);
	for (i = 0; i < 32; i++) {
		hex[2 * i] = hexd[dig[i] >> 4];
		hex[2 * i + 1] = hexd[dig[i] & 15];
	}
	hex[64] = '\0';
	if (strcmp(hex, claim) != 0) {
		snprintf(line, len, "ROSE_PROTECTION=DIVERGED "
			 "reason=settings-unauthenticated "
			 "detail=recomputed-digest-differs");
		return 0;
	}
	if (memcmp(dig, bundle_digest, 16) != 0) {
		snprintf(line, len, "ROSE_PROTECTION=DIVERGED "
			 "reason=settings-bundle-mismatch");
		return 0;
	}
	rose_derive_applied(&f, &ap);
#define CHECK_APPLIED(field, key) do { \
		if (set_long(kvs, n, key, &v) != 0 || v != ap.field) { \
			snprintf(line, len, "ROSE_PROTECTION=DIVERGED " \
				 "reason=settings-content-mismatch " \
				 "detail=" key); \
			return 0; \
		} } while (0)
	CHECK_APPLIED(tcp_timestamps, "sysctl.net.ipv4.tcp_timestamps");
	CHECK_APPLIED(tcp_window_scaling,
		      "sysctl.net.ipv4.tcp_window_scaling");
	CHECK_APPLIED(tcp_sack, "sysctl.net.ipv4.tcp_sack");
	CHECK_APPLIED(tcp_ecn, "sysctl.net.ipv4.tcp_ecn");
	CHECK_APPLIED(ip_default_ttl, "sysctl.net.ipv4.ip_default_ttl");
	CHECK_APPLIED(rwnd_init_packets, "sockops.rwnd_init_packets");
	CHECK_APPLIED(window_clamp, "sockops.window_clamp");
	CHECK_APPLIED(needs_ecn, "sockops.needs_ecn");
	CHECK_APPLIED(advmss_v4, "route.advmss_v4");
	CHECK_APPLIED(advmss_v6, "route.advmss_v6");
#undef CHECK_APPLIED
#undef DIVERGED_UNAUTH

	{
		static const struct {
			const char *path;
			const char *name;
		} sysctls[5] = {
			{ "/proc/sys/net/ipv4/tcp_timestamps",
			  "net.ipv4.tcp_timestamps" },
			{ "/proc/sys/net/ipv4/tcp_window_scaling",
			  "net.ipv4.tcp_window_scaling" },
			{ "/proc/sys/net/ipv4/tcp_sack",
			  "net.ipv4.tcp_sack" },
			{ "/proc/sys/net/ipv4/tcp_ecn",
			  "net.ipv4.tcp_ecn" },
			{ "/proc/sys/net/ipv4/ip_default_ttl",
			  "net.ipv4.ip_default_ttl" },
		};
		long wants[5], live;
		int s;

		wants[0] = ap.tcp_timestamps;
		wants[1] = ap.tcp_window_scaling;
		wants[2] = ap.tcp_sack;
		wants[3] = ap.tcp_ecn;
		wants[4] = ap.ip_default_ttl;
		for (s = 0; s < 5; s++) {
			if (read_sysctl_long(sysctls[s].path, &live)
			    != 0) {
				snprintf(line, len,
					 "ROSE_PROTECTION=DIVERGED "
					 "reason=coherence-unreadable "
					 "detail=%s", sysctls[s].name);
				return 0;
			}
			if (live != wants[s]) {
				if (s == 4) {
					/* an ip_default_ttl
					 * mismatch is classified
					 * against the recorded
					 * native and the standby
					 * generation, so the
					 * DIVERGED line names WHICH
					 * wrong value the stack
					 * holds: the recorded
					 * native (coherence not
					 * applied, or reverted),
					 * the standby bundle value
					 * (the rotation/coherence
					 * skew window), or neither
					 * (drift). The native value
					 * itself never enters the
					 * line: only the class
					 * does. */
					int nv4 = -1, nv6 = -1;
					long standby = -1;
					const char *cls = "drift";

					(void)read_recorded_native(
						pin_dir, &nv4, &nv6);
					{
						char bp[1024];
						int bfd;

						snprintf(bp,
							 sizeof(bp),
							 "%s/%s",
							 pin_dir,
							 ROSE_BUNDLE_MAP_NAME);
						bfd = bpf_obj_get(bp);
						if (bfd >= 0) {
							__u32 g;

							for (g = 0;
							     g < ROSE_GENERATIONS;
							     g++) {
								struct rose_bundle ob;

								if (bpf_map_lookup_elem(bfd, &g, &ob) == 0 &&
								    ob.magic == ROSE_MAGIC &&
								    (ob.flags & ROSE_BUNDLE_F_VALID) &&
								    memcmp(ob.profile_digest, bundle_digest, 16) != 0)
									standby = ob.ttl_v4;
							}
							close(bfd);
						}
					}
					if (nv4 >= 0 && live == nv4)
						cls = "at-recorded-native";
					else if (standby >= 0 &&
						 live == standby)
						cls = "rotation-coherence-skew";
					snprintf(line, len,
						 "ROSE_PROTECTION=DIVERGED "
						 "reason=coherence-mismatch "
						 "detail=%s expected=%ld "
						 "live=%ld class=%s",
						 sysctls[s].name,
						 wants[s], live, cls);
					return 0;
				}
				snprintf(line, len,
					 "ROSE_PROTECTION=DIVERGED "
					 "reason=coherence-mismatch "
					 "detail=%s expected=%ld "
					 "live=%ld", sysctls[s].name,
					 wants[s], live);
				return 0;
			}
		}
	}
	{
		int oif = -1;

		if (ap.advmss_v4 != 0 || ap.advmss_v6 != 0) {
			oif = attach_ifindex_from_state();
			if (oif <= 0) {
				snprintf(line, len,
					 "ROSE_PROTECTION=DIVERGED "
					 "reason=coherence-unreadable "
					 "detail=attach-iface");
				return 0;
			}
		}
		if (ap.advmss_v4 != 0) {
			int rc = route_advmss_check(AF_INET, ap.advmss_v4,
						    oif, detail,
						    sizeof(detail));

			if (rc < 0) {
				snprintf(line, len,
					 "ROSE_PROTECTION=DIVERGED "
					 "reason=coherence-unreadable "
					 "detail=routes-v4");
				return 0;
			}
			if (rc > 0) {
				snprintf(line, len,
					 "ROSE_PROTECTION=DIVERGED "
					 "reason=coherence-mismatch "
					 "detail=%s", detail);
				return 0;
			}
		}
		if (ap.advmss_v6 != 0) {
			int rc = route_advmss_check(AF_INET6, ap.advmss_v6,
						    oif, detail,
						    sizeof(detail));

			if (rc < 0) {
				snprintf(line, len,
					 "ROSE_PROTECTION=DIVERGED "
					 "reason=coherence-unreadable "
					 "detail=routes-v6");
				return 0;
			}
			if (rc > 0) {
				snprintf(line, len,
					 "ROSE_PROTECTION=DIVERGED "
					 "reason=coherence-mismatch "
					 "detail=%s", detail);
				return 0;
			}
		}
	}
	return 1;
}


static int cmd_watch(const char *pin_dir, const char *out_path,
		     long interval_s, long iterations,
		     const char *settings_path)
{
	long i = 0;
	int worst = 0; /* 0 ok, 5 not-protected, 6 diverged */

	for (;;) {
		char line[768];
		uint8_t bdigest[16];
		int prot;

		prot = eval_protection(pin_dir, line, sizeof(line),
				       bdigest);
		if (!prot) {
			/* the exit code remembers */
			if (worst == 0)
				worst = 5;
		} else if (settings_path) {
			char dline[768];

			if (eval_coherence(settings_path, bdigest,
					   pin_dir, dline,
					   sizeof(dline)) == 0) {
				snprintf(line, sizeof(line), "%s",
					 dline);
				worst = 6;
			} else {
				strncat(line, " coherence=verified",
					sizeof(line) - strlen(line) - 1);
			}
		}
		/* A73 + A75: every verdict line (stdout and the
		 * artifact, which is this line) names its namespace
		 * and its moment: netns inode, wall time, boot id.
		 * A verdict computed in a namespace other than the
		 * attach namespace recorded at load-attach is not a
		 * verdict about the protected stack at all: it reads
		 * NOT_PROTECTED reason=wrong-netns, so no consumer
		 * can mistake it for the attach namespace's state.
		 * The timestamp and boot id are also cohere's
		 * freshness evidence for the A40 gate. */
		{
			struct rose_state wst;
			unsigned long ino = current_netns_ino();
			char bid[64], extra[192];

			state_load(&wst);
			if (wst.present && wst.netns_ino && ino &&
			    wst.netns_ino != ino) {
				snprintf(line, sizeof(line),
					 "ROSE_PROTECTION=NOT_PROTECTED "
					 "reason=wrong-netns");
				if (worst == 0)
					worst = 5;
			}
			read_boot_id(bid, sizeof(bid));
			snprintf(extra, sizeof(extra),
				 " netns_ino=%lu ts=%lld boot_id=%s",
				 ino, (long long)time(NULL), bid);
			strncat(line, extra,
				sizeof(line) - strlen(line) - 1);
		}
		if (prot && !settings_path)
			strncat(line, " scope=attachment coherence=unchecked",
				sizeof(line) - strlen(line) - 1);
		printf("%s\n", line);
		fflush(stdout);
		if (out_path &&
		    watch_write_artifact(out_path, line) != 0)
			fprintf(stderr, "rose_manager: watch: cannot "
				"write status artifact %s: %s\n",
				out_path, strerror(errno));
		i++;
		if (iterations > 0) {
			if (i >= iterations)
				break;
		} else if (interval_s <= 0) {
			break; /* single poll */
		}
		sleep((unsigned int)(interval_s > 0 ? interval_s : 5));
	}
	if (worst == 6)
		return ROSE_WATCH_DIVERGED;
	return worst == 5 ? ROSE_WATCH_NOT_PROTECTED : 0;
}

/* ------------------------------------------------------------------ */
/* Subcommand: detach (owned filters only)                             */
/* ------------------------------------------------------------------ */

/* A70's pin-chain recovery, defined below with emergency-detach;
 * cmd_detach reconciles identity by the same rules. */
static int recover_identity_from_link_pin(const char *pin_dir,
					  int ifindex,
					  uint32_t *prog_id,
					  uint8_t prog_tag[8]);

/* Does prog_id reference map_id? The classic detach's binding
 * when neither the state file nor the pins supply an identity:
 * the filter at the Rose slot must reference THIS installation's
 * pinned bundle map. */
static int prog_references_map(uint32_t prog_id, uint32_t map_id)
{
	struct bpf_prog_info info = {};
	uint32_t map_ids[ROSE_MAX_PROG_MAPS];
	__u32 len = sizeof(info);
	int fd, i, rc = -1;

	fd = bpf_prog_get_fd_by_id(prog_id);
	if (fd < 0)
		return -1;
	info.nr_map_ids = ROSE_MAX_PROG_MAPS;
	info.map_ids = (uint64_t)(uintptr_t)map_ids;
	if (bpf_obj_get_info_by_fd(fd, &info, &len) == 0)
		for (i = 0; i < (int)info.nr_map_ids &&
			    i < ROSE_MAX_PROG_MAPS; i++)
			if (map_ids[i] == map_id)
				rc = 0;
	close(fd);
	return rc;
}

/* Subcommand: detach.
 *
 * A96 + A27 rework. Detach now reports success only for a
 * detachment it VERIFIED against kernel state it could actually
 * read:
 *
 *   - Identity is reconciled by A70's rules (shared with
 *     emergency-detach): the pins win over the state file, the
 *     state file supplies identity when the pins cannot, and
 *     name-only matching is gone. A program is detached
 *     because its ID and tag verify against one of those two
 *     records, never because it carries the Rose name.
 *   - A failed TCX enumeration refuses. The pre-A96 code
 *     treated a failed enumeration, and a program whose tag
 *     could not be read, as "not ours" and fell through to the
 *     classic slot, whose empty answer it reported as success:
 *     under CAP_NET_ADMIN, CAP_BPF, or both (BPF_PROG_QUERY
 *     needs CAP_NET_ADMIN here; prog-info-by-id needs more),
 *     detach printed "no filter at slot", returned 0, and left
 *     the TCX program attached. Every read below is therefore
 *     a verdict input and must be conclusive: enumeration
 *     failure, an unreadable enumerated program, a live pin
 *     enumeration does not list, and a post-detach re-query
 *     that still shows the program all refuse or report
 *     UNCERTAIN, journaled, never rc 0.
 *   - The classic slot's empty answer is -EINVAL on this
 *     kernel + libbpf (probed 2026-12-08: no clsact qdisc, and
 *     clsact present without a filter at the slot, both read
 *     -EINVAL; a present filter reads 0). Any other error is a
 *     failed read, not an absence. */
static int cmd_detach(const char *iface, const char *pin_dir)
{
	DECLARE_LIBBPF_OPTS(bpf_tc_hook, hook,
			    .attach_point = BPF_TC_EGRESS);
	DECLARE_LIBBPF_OPTS(bpf_tc_opts, opts,
			    .handle = ROSE_TC_HANDLE,
			    .priority = ROSE_TC_PRIORITY);
	struct rose_state st;
	struct bpf_prog_info info = {};
	__u32 len = sizeof(info);
	uint32_t pin_id = 0;
	uint8_t pin_tag[8];
	uint32_t want_id = 0;
	uint8_t want_tag[8];
	char link_path[1024];
	int have_pin, have_id = 0, discrepancy = 0;
	int ifindex, fd, rc;

	if (context_guard() != 0)
		return 1;
	ifindex = (int)if_nametoindex(iface);
	if (!ifindex) {
		fprintf(stderr, "rose_manager: no such interface %s\n",
			iface);
		return 1;
	}
	snprintf(link_path, sizeof(link_path), "%s/%s", pin_dir,
		 ROSE_LINK_NAME);

	/* detach is state-dependent; the gate runs before any
	 * identity is derived from the file. */
	state_load(&st);
	{
		int gate_rc = state_refuse_untrusted("detach", &st);

		if (gate_rc != 0)
			return gate_rc;
	}

	/* Identity reconciliation. */
	have_pin = recover_identity_from_link_pin(pin_dir, ifindex,
						  &pin_id, pin_tag) == 0;
	if (st.present && st.has_tag && have_pin) {
		if (pin_id != st.prog_id ||
		    memcmp(pin_tag, st.prog_tag, 8) != 0)
			discrepancy = 1;
		want_id = pin_id;
		memcpy(want_tag, pin_tag, 8);
		have_id = 1;
	} else if (st.present && st.has_tag) {
		want_id = st.prog_id;
		memcpy(want_tag, st.prog_tag, 8);
		have_id = 1;
	} else if (have_pin) {
		want_id = pin_id;
		memcpy(want_tag, pin_tag, 8);
		have_id = 1;
	} else if (st.present && st.prog_id) {
		fprintf(stderr, "rose_manager: detach: attach state "
			"records no program tag and the pin chain "
			"cannot supply one; identity cannot be "
			"verified, refusing (A27)\n");
		journal_log("refused detach iface=%s: tagless state "
			    "and pin recovery failed; identity "
			    "unverifiable (A27)", iface);
		return 2;
	}
	if (discrepancy)
		journal_log("detach iface=%s: state identity DISAGREED "
			    "with the pins; the recovered identity "
			    "was used (A70/A27)", iface);

	/* TCX world first: if the identified program is attached
	 * via TCX, detach it by closing the pinned link (fd
	 * ownership is what makes TCX detach safe; the pin is
	 * removed first so no new opener can resurrect it).
	 * Foreign TCX programs are never touched. */
	{
		uint32_t tcx_ids[16];
		uint32_t tcx_count = 0;
		int qi, listed = 0;

		rc = tcx_query_progs(ifindex, tcx_ids, 16, &tcx_count,
				     NULL);
		if (rc != 0) {
			fprintf(stderr, "rose_manager: detach: cannot "
				"enumerate TCX egress programs on %s "
				"(%s); detachment NOT performed and "
				"NOT verified, refusing (A96)\n",
				iface, strerror(-rc));
			journal_log("refused detach iface=%s: TCX "
				    "enumeration failed (%s); "
				    "detachment not performed (A96)",
				    iface, strerror(-rc));
			return 2;
		}
		if (have_id)
			for (qi = 0; qi < (int)tcx_count && qi < 16;
			     qi++)
				if (tcx_ids[qi] == want_id)
					listed = 1;
		if (have_pin && !listed) {
			/* The pinned link is alive and holds this
			 * program (the recovery verified the chain),
			 * yet enumeration does not list it: the
			 * enumeration is not showing the kernel
			 * state detach would act on. */
			fprintf(stderr, "rose_manager: detach: the "
				"pinned link holds prog %u on %s but "
				"TCX enumeration does not list it; the "
				"enumeration cannot be trusted, "
				"refusing (A96)\n", want_id, iface);
			journal_log("refused detach iface=%s: pinned "
				    "link prog %u absent from TCX "
				    "enumeration; enumeration untrusted "
				    "(A96)", iface, want_id);
			return 2;
		}
		if (have_id && !listed &&
		    access(link_path, F_OK) == 0) {
			/* State records the attach and a link pin
			 * exists, but the pin chain could not be
			 * read and enumeration does not list the
			 * program: under the current capabilities
			 * one of these reads is not showing the
			 * truth, so no absence may be claimed. */
			fprintf(stderr, "rose_manager: detach: prog "
				"%u is recorded on %s and a link pin "
				"exists, but the pin chain is "
				"unreadable and TCX enumeration does "
				"not list it; detachment cannot be "
				"verified, refusing (A96)\n",
				want_id, iface);
			journal_log("refused detach iface=%s: recorded "
				    "prog %u not enumerated and the "
				    "link pin is unreadable; detachment "
				    "unverifiable (A96)", iface, want_id);
			return 2;
		}
		if (have_id && listed) {
			struct bpf_prog_info oi = {};
			int link_fd, still = 0;

			if (prog_info_by_id(want_id, &oi) != 0) {
				fprintf(stderr, "rose_manager: detach: "
					"prog %u is TCX-attached on %s "
					"but its identity cannot be read "
					"under the current capabilities; "
					"ownership cannot be verified, "
					"refusing (A96)\n", want_id,
					iface);
				journal_log("refused detach iface=%s: "
					    "prog %u enumerated but its "
					    "info is unreadable; "
					    "ownership unverifiable "
					    "(A96)", iface, want_id);
				return 2;
			}
			if (strcmp(oi.name, ROSE_PROG_NAME) != 0 ||
			    memcmp(oi.tag, want_tag, 8) != 0) {
				fprintf(stderr, "rose_manager: detach: "
					"the TCX prog %u on %s is not "
					"the identified Rose program "
					"(name or tag mismatch); "
					"refusing\n", want_id, iface);
				journal_log("refused detach iface=%s: "
					    "enumerated prog %u fails the "
					    "identity check (A27)", iface,
					    want_id);
				return 2;
			}
			journal_log("intent detach(tcx) iface=%s "
				    "prog_id=%u", iface, want_id);
			link_fd = bpf_obj_get(link_path);
			if (link_fd < 0) {
				fprintf(stderr,
					"rose_manager: Rose TCX prog on %s "
					"but no pinned link at %s; cannot "
					"prove ownership, refusing\n",
					iface, link_path);
				return 2;
			}
			unlink(link_path);
			close(link_fd);
			/* prove the post-condition before
			 * reporting success. */
			tcx_count = 0;
			rc = tcx_query_progs(ifindex, tcx_ids, 16,
					     &tcx_count, NULL);
			if (rc == 0) {
				for (qi = 0; qi < (int)tcx_count &&
					    qi < 16; qi++)
					if (tcx_ids[qi] == want_id)
						still = 1;
				if (still) {
					fprintf(stderr, "rose_manager: "
						"detach: prog %u still "
						"attached on %s after the "
						"link close; state "
						"UNCERTAIN\n", want_id,
						iface);
					journal_log("detach iface=%s "
						    "FAILED: prog %u still "
						    "attached after link "
						    "close (A96)", iface,
						    want_id);
					return 2;
				}
			} else {
				fprintf(stderr, "rose_manager: detach: "
					"the pinned link for prog %u on "
					"%s was closed but detachment "
					"could not be verified "
					"(enumeration now fails: %s); "
					"state UNCERTAIN\n", want_id,
					iface, strerror(-rc));
				journal_log("detach iface=%s UNCERTAIN: "
					    "link closed for prog %u but "
					    "the verification enumeration "
					    "failed (%s) (A96)", iface,
					    want_id, strerror(-rc));
				return 2;
			}
			if (detach_ts_link(pin_dir, iface) != 0)
				return 2;
			journal_log("receipt detach(tcx) iface=%s ok",
				    iface);
			printf("detached(tcx): iface=%s (pinned link "
			       "closed)\n", iface);
			return 0;
		}
		if (!have_id) {
			/* No identity from the state file or the
			 * pins: a Rose-named TCX program here cannot
			 * be bound to this installation, and an
			 * unreadable one cannot be cleared. Either
			 * way the TCX world may not be reported
			 * empty of Rose. */
			for (qi = 0; qi < (int)tcx_count && qi < 16;
			     qi++) {
				struct bpf_prog_info oi = {};

				if (prog_info_by_id(tcx_ids[qi], &oi) != 0) {
					fprintf(stderr, "rose_manager: "
						"detach: TCX prog %u on "
						"%s cannot be inspected "
						"under the current "
						"capabilities; detachment "
						"cannot be verified, "
						"refusing (A96)\n",
						tcx_ids[qi], iface);
					journal_log("refused detach "
						    "iface=%s: enumerated "
						    "prog %u is unreadable; "
						    "detachment unverifiable "
						    "(A96)", iface,
						    tcx_ids[qi]);
					return 2;
				}
				if (strcmp(oi.name, ROSE_PROG_NAME) == 0) {
					fprintf(stderr, "rose_manager: "
						"detach: a Rose TCX prog "
						"%u is attached on %s but "
						"neither the state file "
						"nor the pins identify it; "
						"refusing to detach an "
						"unbound program (A27)\n",
						tcx_ids[qi], iface);
					journal_log("refused detach "
						    "iface=%s: Rose TCX "
						    "prog %u attached with "
						    "no state or pin "
						    "identity (A27)",
						    iface, tcx_ids[qi]);
					return 2;
				}
			}
		}
	}

	/* Classic clsact slot: reached only when the TCX world is
	 * conclusively clear of the identified program. */
	hook.ifindex = ifindex;
	rc = bpf_tc_query(&hook, &opts);
	if (rc != 0) {
		if (rc == -EINVAL) {
			printf("detach: no filter at slot (handle 0x%x, "
			       "priority %u) on %s\n", ROSE_TC_HANDLE,
			       ROSE_TC_PRIORITY, iface);
			return 0;
		}
		fprintf(stderr, "rose_manager: detach: cannot read "
			"the classic slot on %s (%s); detachment "
			"cannot be verified, refusing (A96)\n",
			iface, strerror(-rc));
		journal_log("refused detach iface=%s: classic slot "
			    "query failed (%s); detachment unverifiable "
			    "(A96)", iface, strerror(-rc));
		return 2;
	}
	fd = bpf_prog_get_fd_by_id(opts.prog_id);
	if (fd < 0) {
		fprintf(stderr, "rose_manager: cannot open prog %u\n",
			opts.prog_id);
		return 2;
	}
	rc = bpf_obj_get_info_by_fd(fd, &info, &len);
	close(fd);
	if (rc != 0 || strcmp(info.name, ROSE_PROG_NAME) != 0) {
		fprintf(stderr,
			"rose_manager: filter at slot belongs to '%s', not %s; "
			"refusing to remove a foreign filter\n",
			rc == 0 ? info.name : "?", ROSE_PROG_NAME);
		return 2;
	}
	if (have_id) {
		if (opts.prog_id != want_id ||
		    memcmp(info.tag, want_tag, 8) != 0) {
			fprintf(stderr, "rose_manager: detach: the "
				"filter at the Rose slot is prog %u, "
				"not the identified prog %u (or its tag "
				"differs); refusing\n", opts.prog_id,
				want_id);
			journal_log("refused detach iface=%s: classic "
				    "slot holds prog %u, not the "
				    "identified prog %u (A27)", iface,
				    opts.prog_id, want_id);
			return 2;
		}
	} else {
		/* Bind by referenced maps: the filter must
		 * reference THIS installation's pinned bundle map
		 * (the A18 binding in its map form). */
		char pin_path[1024];
		uint32_t bundle_map_id = 0;
		int mfd, bound;

		snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
			 ROSE_BUNDLE_MAP_NAME);
		mfd = bpf_obj_get(pin_path);
		bound = mfd >= 0 &&
			map_id_of(mfd, &bundle_map_id) == 0 &&
			prog_references_map(opts.prog_id,
					    bundle_map_id) == 0;
		if (mfd >= 0)
			close(mfd);
		if (!bound) {
			fprintf(stderr, "rose_manager: detach: the "
				"filter at the Rose slot cannot be "
				"bound to this installation's pinned "
				"bundle map, and no state or pin "
				"identity exists; refusing (A27)\n");
			journal_log("refused detach iface=%s: classic "
				    "filter prog %u cannot be bound to "
				    "the pinned bundle map (A27)",
				    iface, opts.prog_id);
			return 2;
		}
	}
	{
		uint32_t detached_id = opts.prog_id;

		journal_log("intent detach iface=%s prog_id=%u", iface,
			    detached_id);
		rc = bpf_tc_detach(&hook, &opts);
		if (rc != 0) {
			fprintf(stderr, "rose_manager: detach failed: %s\n",
				strerror(-rc));
			return 2;
		}
	/* prove the post-condition. bpf_tc_detach's own
	 * return is a kernel verdict on the operation, so a
	 * re-query ERROR (other than the empty-slot answer) is
	 * journaled but does not override it; a re-query that
	 * still SHOWS the detached program does. */
	{
		rc = bpf_tc_query(&hook, &opts);
		if (rc == 0 && opts.prog_id == detached_id) {
			fprintf(stderr, "rose_manager: detach: prog "
				"%u still at the classic slot on %s "
				"after detach; state UNCERTAIN\n",
				detached_id, iface);
			journal_log("detach iface=%s FAILED: prog %u "
				    "still at the classic slot after "
				    "detach (A96)", iface, detached_id);
			return 2;
		}
		if (rc != 0 && rc != -EINVAL)
			journal_log("detach iface=%s: post-detach "
				    "re-query of the classic slot "
				    "failed (%s); the kernel detach "
				    "verdict stands (A96)", iface,
				    strerror(-rc));
	}
		if (detach_ts_link(pin_dir, iface) != 0)
			return 2;
		journal_log("receipt detach iface=%s ok", iface);
		printf("detached: iface=%s prog_id=%u (clsact qdisc "
		       "left in place; the harness owns qdisc "
		       "teardown)\n", iface, detached_id);
		return 0;
	}
}

/* open or close the rotation-coherence window in the
 * pinned attach config. Returns 0 on success, 1 when there
 * is no valid cfg (no recorded native: the window has
 * nothing to govern), -1 on a failed read/update of a valid
 * cfg. The write is verified by readback: the cfg the kernel
 * holds after the update is the cfg the data path reads. */
static int cfg_set_rot_window(const char *pin_dir, int open_window)
{
	char pin_path[1024];
	struct rose_attach_cfg cfg, back;
	__u32 zero = 0;
	int fd, rc = -1;

	snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
		 ROSE_CFG_MAP_NAME);
	fd = bpf_obj_get(pin_path);
	if (fd < 0)
		return 1;
	if (bpf_map_lookup_elem(fd, &zero, &cfg) == 0 &&
	    (cfg.flags & ROSE_CFG_F_VALID)) {
		if (open_window)
			cfg.flags |= ROSE_CFG_F_ROT_WINDOW;
		else
			cfg.flags &= ~ROSE_CFG_F_ROT_WINDOW;
		if (bpf_map_update_elem(fd, &zero, &cfg, BPF_ANY) == 0 &&
		    bpf_map_lookup_elem(fd, &zero, &back) == 0 &&
		    !!(back.flags & ROSE_CFG_F_ROT_WINDOW) ==
			    !!open_window)
			rc = 0;
	} else {
		rc = 1;
	}
	close(fd);
	return rc;
}

/* close-rotation-window: rose_rotate.sh calls this
 * after its final watch --settings verification succeeds.
 * The standby generation's absorbing force ends here: from
 * this point only the recorded native and the ACTIVE
 * generation's value classify default. Mutating (takes the
 * lock, latch-gated like apply/rotate). */
static int cmd_close_rotation_window(const char *pin_dir)
{
	if (context_guard() != 0)
		return 1;
	switch (cfg_set_rot_window(pin_dir, 0)) {
	case 0:
		journal_log("rotation window closed: watch --settings "
			    "verified coherence for the active generation "
			    "(A74)");
		printf("rotation_window: closed\n");
		return 0;
	case 1:
		fprintf(stderr, "rose_manager: close-rotation-window: "
			"no valid attach config (no recorded native); "
			"there is no window to close\n");
		return 1;
	default:
		fprintf(stderr, "rose_manager: close-rotation-window: "
			"could not update the attach config\n");
		journal_log("close-rotation-window FAILED: cfg update "
			    "unverified (A74)");
		return 1;
	}
}

/* recover the expected emergency-detach identity from the
 * pinned TCX link when the state file cannot supply it. The
 * chain is pin -> link -> program -> (id, tag, name, type).
 * The link must be a TCX egress link on the requested
 * interface and the program must be the Rose egress program;
 * anything else is not a recovery source. Returns 0 only when
 * the full chain verifies. */
static int recover_identity_from_link_pin(const char *pin_dir,
					  int ifindex,
					  uint32_t *prog_id,
					  uint8_t prog_tag[8])
{
	char link_path[1024];
	struct bpf_link_info info = {};
	struct bpf_prog_info pinfo;
	__u32 len = sizeof(info);
	int fd, rc = -1;

	snprintf(link_path, sizeof(link_path), "%s/%s", pin_dir,
		 ROSE_LINK_NAME);
	fd = bpf_obj_get(link_path);
	if (fd < 0)
		return -1;
	if (bpf_obj_get_info_by_fd(fd, &info, &len) == 0 &&
	    info.type == BPF_LINK_TYPE_TCX &&
	    info.tcx.ifindex == (uint32_t)ifindex &&
	    info.tcx.attach_type == BPF_TCX_EGRESS &&
	    prog_info_by_id(info.prog_id, &pinfo) == 0 &&
	    pinfo.type == BPF_PROG_TYPE_SCHED_CLS &&
	    strcmp(pinfo.name, ROSE_PROG_NAME) == 0) {
		*prog_id = info.prog_id;
		memcpy(prog_tag, pinfo.tag, 8);
		rc = 0;
	}
	close(fd);
	return rc;
}

/* Subcommand: emergency-detach (EXT-AUDIT-3a)                         */
/*                                                                     */
/* The ordinary detach is a mutation and is refused while the          */
/* UNCERTAIN latch is set (A25, asserted by the manager suite).        */
/* That left a latched machine with no way to STOP the rewriting:      */
/* the only latch remedy, clear-latch, re-enables mutations            */
/* without stopping anything. emergency-detach is the stop. It         */
/* runs while latched, but it is not a reset and not a general          */
/* mutation path:                                                      */
/*   - Identity comes from the attach state only, and the FULL         */
/*     binding is verified first (program ID + tag + the               */
/*     referenced-map set equal to the seven pinned maps exactly,        */
/*     the same check apply runs, A18). No state, no recorded          */
/*     tag, an iface the state does not name, or a failed              */
/*     binding refuses, latched or not, and the program stays          */
/*     attached.                                                       */
/*   - The detach is journaled as an emergency detach with the         */
/*     latch state noted, intent before effect (fail closed on         */
/*     a journal failure, A31 pattern) and receipt after.              */
/*   - It does NOT clear the latch: afterwards the program is          */
/*     gone and traffic passes unmodified, but every mutation          */
/*     stays refused until the operator clears the latch               */
/*     explicitly. Detach is a stop, not a reset.                      */
/* ------------------------------------------------------------------ */

static int cmd_emergency_detach(const char *iface, const char *pin_dir)
{
	DECLARE_LIBBPF_OPTS(bpf_tc_hook, hook,
			    .attach_point = BPF_TC_EGRESS);
	DECLARE_LIBBPF_OPTS(bpf_tc_opts, opts,
			    .handle = ROSE_TC_HANDLE,
			    .priority = ROSE_TC_PRIORITY);
	static const char *const map_names[7] = {
		ROSE_BUNDLE_MAP_NAME, ROSE_STATS_MAP_NAME,
		ROSE_SCRATCH_MAP_NAME, ROSE_FLOW_MAP_NAME,
		ROSE_ACTIVE_MAP_NAME, ROSE_FLOW_SCRATCH_MAP_NAME,
		ROSE_CFG_MAP_NAME
	};
	struct rose_state st;
	uint32_t expect_ids[7];
	uint32_t recovered_id = 0;
	uint8_t recovered_tag[8];
	char pin_path[1024];
	const char *identity_source = "state";
	int ifindex, i, latched;
	int have_recovered;
	int state_discrepancy = 0;
	int expect_count = 0, missing_count = 0, missing_pin = -1;

	if (context_guard() != 0)
		return 1;
	ifindex = (int)if_nametoindex(iface);
	if (!ifindex) {
		fprintf(stderr, "rose_manager: no such interface %s\n",
			iface);
		return 1;
	}
	latched = latch_is_set();
	state_load(&st);
	/* try the pin chain BEFORE judging the state file.
	 * The pins are the kernel-side record of the attach; when
	 * the state file (the very thing whose uncertainty latched
	 * the machine) is missing, tagless, or carries a corrupted
	 * tag, the expected identity is recovered from them the
	 * way C-A3 recovers the recorded native from the cfg pin. */
	have_recovered = recover_identity_from_link_pin(pin_dir, ifindex,
							&recovered_id,
							recovered_tag) == 0;
	if (!st.present) {
		if (!have_recovered) {
			fprintf(stderr, "rose_manager: emergency-detach: no "
				"attach state and no recoverable identity "
				"in the pins; refusing\n");
			journal_log("refused emergency-detach iface=%s: no "
				    "attach state and pin recovery failed "
				    "(latch %s)", iface,
				    latched ? "set" : "clear");
			return 1;
		}
		st.prog_id = recovered_id;
		memcpy(st.prog_tag, recovered_tag, 8);
		st.has_tag = 1;
		identity_source = "pins (state missing)";
	} else if (strcmp(st.iface, iface) != 0) {
		fprintf(stderr, "rose_manager: emergency-detach: "
			"attach state records iface %s, not %s; "
			"refusing\n", st.iface, iface);
		return 1;
	} else if (!st.has_tag) {
		if (!have_recovered) {
			fprintf(stderr, "rose_manager: emergency-detach: "
				"attach state records no program tag and "
				"pin recovery failed; identity cannot be "
				"verified; refusing\n");
			journal_log("refused emergency-detach iface=%s: no "
				    "recorded tag and pin recovery failed "
				    "(latch %s)", iface,
				    latched ? "set" : "clear");
			return 1;
		}
		if (st.prog_id && st.prog_id != recovered_id)
			state_discrepancy = 1;
		st.prog_id = recovered_id;
		memcpy(st.prog_tag, recovered_tag, 8);
		st.has_tag = 1;
		identity_source = "pins (state tagless)";
	} else if (have_recovered &&
		   (recovered_id != st.prog_id ||
		    memcmp(recovered_tag, st.prog_tag, 8) != 0)) {
		/* The state tag (or id) disagrees with the program
		 * the pinned link actually points at. The pins are
		 * the protected source: proceed on the recovered
		 * identity and journal the discrepancy. */
		state_discrepancy = 1;
		st.prog_id = recovered_id;
		memcpy(st.prog_tag, recovered_tag, 8);
		identity_source = "pins (state discrepancy)";
	} else if (have_recovered) {
		identity_source = "state+pins (agree)";
	}
	/* ONE missing pin of seven is tolerated: the stop
	 * must not be refused because a single pin file is gone
	 * when the program itself verifies by tag and its
	 * referenced set covers every surviving pin. Two or more
	 * missing pins leaves too little protected evidence and
	 * still refuses. What was NOT verified is journaled in
	 * the intent entry below, by pin name. */
	for (i = 0; i < 7; i++) {
		int mfd;

		snprintf(pin_path, sizeof(pin_path), "%s/%s", pin_dir,
			 map_names[i]);
		mfd = bpf_obj_get(pin_path);
		if (mfd < 0) {
			if (missing_count == 0)
				missing_pin = i;
			missing_count++;
			continue;
		}
		if (map_id_of(mfd, &expect_ids[expect_count]) != 0) {
			close(mfd);
			fprintf(stderr, "rose_manager: "
				"emergency-detach: cannot read the id "
				"of pinned map %s; refusing\n",
				map_names[i]);
			return 1;
		}
		expect_count++;
		close(mfd);
	}
	if (missing_count > 1) {
		fprintf(stderr, "rose_manager: emergency-detach: %d "
			"of seven pinned maps are missing; the "
			"referenced-map set cannot be verified "
			"closely enough; refusing\n", missing_count);
		journal_log("refused emergency-detach iface=%s: %d "
			    "pinned maps missing (latch %s)", iface,
			    missing_count, latched ? "set" : "clear");
		return 1;
	}
	if ((missing_count == 0 &&
	     verify_prog_binding(st.prog_id, st.prog_tag, expect_ids,
				 7) != 0) ||
	    (missing_count == 1 &&
	     verify_prog_binding_partial(st.prog_id, st.prog_tag,
					 expect_ids, expect_count) != 0)) {
		fprintf(stderr, "rose_manager: emergency-detach: "
			"identity verification FAILED for recorded "
			"prog %u; refusing (the program stays "
			"attached)\n", st.prog_id);
		journal_log("refused emergency-detach iface=%s: "
			    "identity verification failed for prog "
			    "%u (latch %s)", iface, st.prog_id,
			    latched ? "set" : "clear");
		return 1;
	}
	if (journal_log("intent emergency-detach iface=%s prog_id=%u "
			"latch=%s (identity source=%s%s; verified: "
			"prog id+tag + %s; NOT verified: %s) (A70)",
			iface, st.prog_id, latched ? "SET" : "clear",
			identity_source,
			state_discrepancy ?
				"; state identity DISAGREED with the pins "
				"and the recovered identity was used" : "",
			missing_count == 0 ?
				"the exact referenced-map set against all "
				"seven pins" :
				"the program's referenced set covering "
				"the six surviving pins",
			missing_count == 0 ? "nothing" :
				map_names[missing_pin])
	    != 0) {
		fprintf(stderr, "rose_manager: emergency-detach: "
			"journal write failed; refusing (fail "
			"closed)\n");
		return 1;
	}

	/* TCX world: the recorded program must be the one attached
	 * at TCX egress on this interface; detach by closing the
	 * pinned link, exactly as cmd_detach does, then prove the
	 * post-condition. */
	{
		uint32_t ids[16], count = 0;
		int attached = 0;

		if (tcx_query_progs(ifindex, ids, 16, &count, NULL) == 0)
			for (i = 0; i < (int)count && i < 16; i++)
				if (ids[i] == st.prog_id)
					attached = 1;
		if (attached) {
			char link_path[1024];
			int link_fd, still = 0;

			snprintf(link_path, sizeof(link_path), "%s/%s",
				 pin_dir, ROSE_LINK_NAME);
			link_fd = bpf_obj_get(link_path);
			if (link_fd < 0) {
				fprintf(stderr, "rose_manager: "
					"emergency-detach: recorded "
					"prog is TCX-attached on %s but "
					"no pinned link at %s; cannot "
					"prove ownership of the attach "
					"point; refusing\n",
					iface, link_path);
				return 2;
			}
			unlink(link_path);
			close(link_fd);
			count = 0;
			if (tcx_query_progs(ifindex, ids, 16, &count,
					    NULL) == 0)
				for (i = 0; i < (int)count && i < 16;
				     i++)
					if (ids[i] == st.prog_id)
						still = 1;
			if (still) {
				fprintf(stderr, "rose_manager: "
					"emergency-detach: prog %u "
					"still attached after the "
					"link close; state UNCERTAIN\n",
					st.prog_id);
				journal_log("emergency-detach iface=%s "
					    "FAILED: prog still "
					    "attached", iface);
				return 2;
			}
			if (detach_ts_link(pin_dir, iface) != 0)
				return 2;
			journal_log("receipt emergency-detach(tcx) "
				    "iface=%s ok; latch left %s",
				    iface, latched ? "SET (mutations "
				    "still refused until clear-latch)"
				    : "clear");
			printf("emergency-detached(tcx): iface=%s "
			       "prog_id=%u latch=%s\n", iface,
			       st.prog_id,
			       latched ? "set (unchanged)" : "clear");
			return 0;
		}
	}

	/* Classic clsact slot: only the recorded program may be
	 * removed from it. */
	hook.ifindex = ifindex;
	if (bpf_tc_query(&hook, &opts) == 0) {
		if (opts.prog_id != st.prog_id) {
			fprintf(stderr, "rose_manager: "
				"emergency-detach: the filter at the "
				"Rose slot is prog %u, not the "
				"recorded prog %u; refusing to remove "
				"a filter the state does not "
				"describe\n", opts.prog_id, st.prog_id);
			return 2;
		}
		if (bpf_tc_detach(&hook, &opts) != 0) {
			fprintf(stderr, "rose_manager: "
				"emergency-detach: detach failed\n");
			return 2;
		}
		if (detach_ts_link(pin_dir, iface) != 0)
			return 2;
		journal_log("receipt emergency-detach iface=%s ok; "
			    "latch left %s", iface,
			    latched ? "SET (mutations still refused "
			    "until clear-latch)" : "clear");
		printf("emergency-detached: iface=%s prog_id=%u "
		       "latch=%s\n", iface, st.prog_id,
		       latched ? "set (unchanged)" : "clear");
		return 0;
	}

	/* Nothing attached: the stop emergency-detach exists to
	 * perform is already the state of the world. */
	journal_log("receipt emergency-detach iface=%s: recorded "
		    "prog %u not attached; nothing to stop; latch "
		    "left %s", iface, st.prog_id,
		    latched ? "SET" : "clear");
	printf("emergency-detach: prog %u is not attached on %s; "
	       "nothing to stop (latch %s)\n", st.prog_id, iface,
	       latched ? "set (unchanged)" : "clear");
	return 0;
}

/* ------------------------------------------------------------------ */
/* Subcommand: cleanup (Phase 4, detach-residue ruling)                */
/*                                                                     */
/* Every detach leaves the installation's residue behind on purpose:   */
/* the seven map pins, the state file, and the coherence marker are    */
/* the A70/C-A3 recovery surface (emergency-detach rebuilds its        */
/* identity from the pins when the state file is missing or corrupt),  */
/* so emergency-detach never clears them, and neither does the         */
/* planned detach primitive. Disposal is a separate, explicit act:     */
/* this verb. It archives the residue (the state file and the marker   */
/* copied verbatim; the pins, which are kernel objects and cannot be   */
/* copied as files, recorded in a manifest with their kernel           */
/* identities), journals the intent BEFORE removing anything (A8       */
/* discipline), removes the pins, the state file and its .tmp          */
/* sibling, and the marker, and verifies the removal.                  */
/*                                                                     */
/* Refusals: cleanup refuses while a Rose program is attached, and     */
/* the attachment test reads LIVE KERNEL STATE (the pinned links,      */
/* the TCX program list, the classic TC slot on the recorded           */
/* interface), never the state file alone: a deleted or stale state    */
/* file must not make a live installation disposable. Cleanup is       */
/* latch-gated in main like every other disposal-class mutation:       */
/* while the UNCERTAIN latch is set the recovery surface is the one    */
/* thing that must survive, and emergency-detach (the stop) stays      */
/* the only latch-exempt path. A partial residue (a pin already        */
/* missing, no state file) is archived and removed as found, with      */
/* the gaps named in the manifest and the journal; it is not an        */
/* error. Running cleanup with nothing to clean is a journaled         */
/* no-op success.                                                      */
/*                                                                     */
/* Retention: the archives cleanup creates are pruned to         */
/* the most recent ROSE_ARCHIVE_KEEP per state dir, at cleanup         */
/* time (the packaged init's boot housekeeping calls cleanup,          */
/* so the bound holds there too), and every prune removal is           */
/* journaled. The epoch counter and the identity secret are            */
/* NOT residue and are never in this verb's disposal set: they         */
/* live beside the state file, not in it, and outlive every            */
/* cleanup by design.                                            */

static const char *const rose_map_pin_names[] = {
	ROSE_BUNDLE_MAP_NAME, ROSE_STATS_MAP_NAME, ROSE_SCRATCH_MAP_NAME,
	ROSE_FLOW_MAP_NAME, ROSE_ACTIVE_MAP_NAME,
	ROSE_FLOW_SCRATCH_MAP_NAME, ROSE_CFG_MAP_NAME,
};
static const char *const rose_link_pin_names[] = {
	ROSE_LINK_NAME, ROSE_TS_LINK_NAME,
};
#define ROSE_N_MAP_PINS \
	(int)(sizeof(rose_map_pin_names) / sizeof(rose_map_pin_names[0]))
#define ROSE_N_LINK_PINS \
	(int)(sizeof(rose_link_pin_names) / sizeof(rose_link_pin_names[0]))

/* Live-kernel attachment probe for cleanup. Returns 1 and fills
 * how[] when a Rose program is attached, 0 when every reachable
 * check says detached. The state file may supply the interface
 * name; no verdict rests on the state file. */
static int cleanup_probe_attached(const char *iface, const char *pin_dir,
				  char *how, size_t how_len)
{
	char path[1024];
	int i, fd;

	/* A pinned link is a live kernel object: while it exists,
	 * the program it holds is attached. Both links are probed
	 * (the egress TCX link and the TS pairing link). */
	for (i = 0; i < ROSE_N_LINK_PINS; i++) {
		snprintf(path, sizeof(path), "%s/%s", pin_dir,
			 rose_link_pin_names[i]);
		fd = bpf_obj_get(path);
		if (fd >= 0) {
			struct bpf_link_info li = {};
			__u32 len = sizeof(li);

			if (bpf_obj_get_info_by_fd(fd, &li, &len) == 0)
				snprintf(how, how_len,
					 "pinned link %s is alive (link id "
					 "%u, prog %u)",
					 rose_link_pin_names[i], li.id,
					 li.prog_id);
			else
				snprintf(how, how_len,
					 "pinned link %s is alive",
					 rose_link_pin_names[i]);
			close(fd);
			return 1;
		}
	}

	if (iface && iface[0]) {
		int ifindex = (int)if_nametoindex(iface);

		if (ifindex > 0) {
			uint32_t ids[16];
			uint32_t count = 0, qi;

			if (tcx_query_progs(ifindex, ids, 16, &count,
					    NULL) == 0) {
				for (qi = 0; qi < count && qi < 16; qi++) {
					struct bpf_prog_info oi = {};

					if (prog_info_by_id(ids[qi], &oi) == 0 &&
					    strcmp(oi.name, ROSE_PROG_NAME) == 0) {
						snprintf(how, how_len,
							 "TCX prog %u (%s) on %s",
							 oi.id, oi.name, iface);
						return 1;
					}
				}
			}
			{
				DECLARE_LIBBPF_OPTS(bpf_tc_hook, hook,
						    .attach_point = BPF_TC_EGRESS);
				DECLARE_LIBBPF_OPTS(bpf_tc_opts, opts,
						    .handle = ROSE_TC_HANDLE,
						    .priority = ROSE_TC_PRIORITY);

				hook.ifindex = ifindex;
				if (bpf_tc_query(&hook, &opts) == 0) {
					int pfd = bpf_prog_get_fd_by_id(opts.prog_id);

					if (pfd >= 0) {
						struct bpf_prog_info pi = {};
						__u32 len = sizeof(pi);
						int rc = bpf_obj_get_info_by_fd(pfd, &pi, &len);

						close(pfd);
						if (rc == 0 &&
						    strcmp(pi.name, ROSE_PROG_NAME) == 0) {
							snprintf(how, how_len,
								 "classic TC prog %u (%s) at the Rose slot on %s",
								 pi.id, pi.name, iface);
							return 1;
						}
					}
				}
			}
		}
	}
	return 0;
}

/* Cleanup archive copy bound: every archived record
 * is a small text file. 16 MiB is orders of magnitude past any
 * legitimate state, marker, or VPN record, and it caps what a
 * planted oversized file can make cleanup copy. */
#define ROSE_CLEANUP_COPY_MAX (16L << 20)

static int copy_file_bytes(const char *src, int dir, const char *dst)
{
	char buf[4096];
	int in, out, rc = -1;
	ssize_t n;
	struct stat sb;
	long total = 0;

	/* O_NOFOLLOW: a symlinked record archives nothing, it
	 * refuses. O_NONBLOCK: opening a FIFO must not hang the
	 * privileged cleanup before the regular-file check can
	 * refuse it. The fstat check then refuses FIFOs, devices,
	 * sockets, and directories by type, and the size bound
	 * refuses oversized regular files, before a byte is
	 * copied. */
	in = open(src, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
	if (in < 0)
		return -1;
	if (fstat(in, &sb) != 0 || !S_ISREG(sb.st_mode) ||
	    sb.st_size < 0 || sb.st_size > ROSE_CLEANUP_COPY_MAX) {
		close(in);
		return -1;
	}
	out = openat(dir, dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
	if (out < 0) {
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof(buf))) > 0) {
		ssize_t off = 0;

		total += (long)n;
		if (total > ROSE_CLEANUP_COPY_MAX)
			goto done;

		while (off < n) {
			ssize_t w = write(out, buf + off, (size_t)(n - off));

			if (w <= 0)
				goto done;
			off += w;
		}
	}
	if (n == 0 && fsync(out) == 0)
		rc = 0;
done:
	close(in);
	if (close(out) != 0)
		rc = -1;
	return rc;
}

/* Cleanup archive retention: see the cmd_cleanup header
 * comment. The disposal set is exactly the residue named
 * there; pruning touches only cleanup-* directories under the
 * archive root, never anything else in the state dir. */
#define ROSE_ARCHIVE_KEEP 5

struct archive_ent {
	dev_t dev;
	ino_t ino;
	char name[256];
	time_t mtime;
	long mtime_nsec;
};

static int archive_ent_cmp(const void *a, const void *b)
{
	const struct archive_ent *ea = a, *eb = b;

	if (ea->mtime != eb->mtime)
		return ea->mtime < eb->mtime ? 1 : -1;
	if (ea->mtime_nsec != eb->mtime_nsec)
		return ea->mtime_nsec < eb->mtime_nsec ? 1 : -1;
	return strcmp(eb->name, ea->name);
}

static int cleanup_archive_name(const char *name)
{
	if (strncmp(name, "cleanup-", 8) || strspn(name + 8, "0123456789") != 8 ||
	    name[16] != '-' || strspn(name + 17, "0123456789") != 6)
		return 0;
	const char *suffix = name + 23;
	if (!*suffix)
		return 1;
	return *suffix == '-' && suffix[1] >= '1' && suffix[1] <= '9' &&
	       (suffix[2] == '\0' || (isdigit((unsigned char)suffix[2]) && !suffix[3]));
}

/* Inspect the entire archive before removing any known file. Keep the
 * manifest until last so an interrupted removal remains identifiable. */
static int inspect_archive(int root, const struct archive_ent *ent, const char *path, int prune)
{
	const char *files[] = { "rose-state.txt", "rose-state.txt.tmp",
				"rose-coherence.applied", "pins-manifest.txt" };
	int present[4] = {0}, result = -1;
	int fd = open_rose_dir_at(root, ent->name, PRIVATE_DIR);
	struct stat st;
	DIR *dir;
	char header[1500], expected[1500];

	if (fd < 0)
		return -1;
	dir = fdopendir(fd);
	if (!dir) {
		close(fd);
		return -1;
	}
	if (fstat(fd, &st) || st.st_dev != ent->dev || st.st_ino != ent->ino)
		goto done;
	for (;;) {
		errno = 0;
		struct dirent *de = readdir(dir);
		if (!de) {
			if (errno)
				goto done;
			break;
		}
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		int i;
		for (i = 0; i < 4; i++)
			if (!strcmp(de->d_name, files[i]))
				break;
		if (i == 4 || fstatat(fd, files[i], &st, AT_SYMLINK_NOFOLLOW) ||
		    !S_ISREG(st.st_mode) || st.st_uid || st.st_nlink != 1)
			goto done;
		present[i] = 1;
	}
	if (!present[3])
		goto done;
	int mf = openat(fd, files[3], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (mf < 0)
		goto done;
	int len = snprintf(expected, sizeof(expected), "cleanup archive %s\n", path);
	ssize_t got = read(mf, header, sizeof(header));
	close(mf);
	if (len < 0 || (size_t)len >= sizeof(expected) || got < len ||
	    memcmp(header, expected, (size_t)len))
		goto done;
	if (!prune) {
		result = 0;
		goto done;
	}
	if (journal_log("intent prune archive=%s", path) != 0)
		goto done;
	for (int i = 0; i < 4; i++)
		if (present[i] && unlinkat(fd, files[i], 0))
			goto done;
	if (!fstatat(root, ent->name, &st, AT_SYMLINK_NOFOLLOW) &&
	    st.st_dev == ent->dev && st.st_ino == ent->ino)
		result = unlinkat(root, ent->name, AT_REMOVEDIR);
done:
	closedir(dir);
	return result;
}

static void prune_cleanup_archives(const char *archive_root)
{
	int root = open_rose_dir_at(AT_FDCWD, archive_root, PRIVATE_DIR);
	DIR *d = root < 0 ? NULL : fdopendir(root);
	struct dirent *de;
	struct archive_ent *ents = NULL;
	size_t n = 0, cap = 0, i;
	char path[1408];

	if (!d) {
		if (root >= 0 || errno != ENOENT)
			fprintf(stderr, "rose_manager: cannot safely inspect %s: %s\n",
				archive_root, strerror(errno));
		if (root >= 0)
			close(root);
		return;
	}
	for (;;) {
		struct stat sb;
		errno = 0;
		de = readdir(d);
		if (!de) {
			if (errno) {
				fprintf(stderr, "rose_manager: incomplete archive scan; skipping prune\n");
				free(ents);
				closedir(d);
				return;
			}
			break;
		}
		if (!cleanup_archive_name(de->d_name))
			continue;
		if (fstatat(root, de->d_name, &sb, AT_SYMLINK_NOFOLLOW) ||
		    !S_ISDIR(sb.st_mode) || sb.st_uid || sb.st_gid ||
		    (sb.st_mode & 07777) != 0700) {
			fprintf(stderr, "rose_manager: skipping unsafe archive %s\n", de->d_name);
			continue;
		}
		if (n == cap) {
			struct archive_ent *grown;

			cap = cap ? cap * 2 : 16;
			grown = realloc(ents, cap * sizeof(*ents));
			if (!grown) {
				free(ents);
				closedir(d);
				journal_log("cleanup prune: out of memory "
					    "listing %s; pruning skipped",
					    archive_root);
				return;
			}
			ents = grown;
		}
		snprintf(ents[n].name, sizeof(ents[n].name), "%s",
			 de->d_name);
		ents[n].dev = sb.st_dev;
		ents[n].ino = sb.st_ino;
		ents[n].mtime = sb.st_mtime;
		ents[n].mtime_nsec = (long)sb.st_mtim.tv_nsec;
		snprintf(path, sizeof(path), "%s/%s", archive_root, ents[n].name);
		if (inspect_archive(root, &ents[n], path, 0) != 0) {
			fprintf(stderr, "rose_manager: preserving unrecognized archive %s\n", path);
			continue;
		}
		n++;
	}
	if (n <= ROSE_ARCHIVE_KEEP) {
		closedir(d);
		free(ents);
		return;
	}
	qsort(ents, n, sizeof(*ents), archive_ent_cmp);
	for (i = ROSE_ARCHIVE_KEEP; i < n; i++) {
		snprintf(path, sizeof(path), "%s/%s", archive_root,
			 ents[i].name);
		if (inspect_archive(root, &ents[i], path, 1) == 0)
			journal_log("cleanup prune: removed old archive "
				    "%s (retention: most recent %d)",
				    path, ROSE_ARCHIVE_KEEP);
		else {
			journal_log("cleanup prune: FAILED to remove "
				    "old archive %s; retention bound "
				    "not met", path);
			fprintf(stderr, "rose_manager: cleanup: "
				"prune of old archive %s incomplete\n", path);
		}
	}
	closedir(d);
	free(ents);
}


static int cmd_cleanup(const char *iface_arg, const char *pin_dir)
{
	struct rose_state st;
	const char *iface = iface_arg;
	char how[256] = "";
	char path[1024];
	int archive_fd = -1;
	char archive_root[1024], archive_dir[1088], state_tmp[1088];
	char missing_names[512] = "";
	int have_state, have_state_tmp, have_marker;
	int map_present[16], link_present[4];
	int n_present = 0, n_missing_maps = 0, i;
	int failed = 0, removed_pins = 0;
	int dir_state = 0; /* 0 absent, 1 removed, 2 retained */

	if (context_guard() != 0)
		return 1;
	/* VPN V3.1 (the adversary's S5x case): cleanup copies
	 * the state records into its archive verbatim; a
	 * symlinked record would archive a foreign file's bytes
	 * under the record's name, and a symlinked journal
	 * would take the audit trail elsewhere. Refuse all
	 * three by name before anything is read or copied.
	 * (journal_log itself also refuses a symlinked journal
	 * now, so this refusal may be the last line that could
	 * have been journaled; it is printed, and the refusal
	 * of the journal write is itself the fail-closed
	 * outcome.) */
	{
		const char *guarded[3];
		int gi;

		guarded[0] = state_path;
		guarded[1] = vpn_path;
		guarded[2] = journal_path;
		for (gi = 0; gi < 3; gi++) {
			struct stat lst;

			if (lstat(guarded[gi], &lst) == 0 &&
			    S_ISLNK(lst.st_mode)) {
				fprintf(stderr, "rose_manager: "
					"cleanup: %s is a symbolic "
					"link; cleanup refuses to "
					"follow it (VPN V3.1). "
					"Nothing was removed.\n",
					guarded[gi]);
				journal_log("refused cleanup: %s is "
					    "a symbolic link; "
					    "nothing removed "
					    "(VPN V3.1)", guarded[gi]);
				return 2;
			}
		}
	}
	state_load(&st);
	/* a state file that failed its integrity check does
	 * not get to name the probe interface; the probe then rests
	 * on the pinned links and the caller's --iface alone. */
	if (!iface && st.present && !st.integrity_failed && st.iface[0])
		iface = st.iface;

	if (cleanup_probe_attached(iface, pin_dir, how, sizeof(how))) {
		fprintf(stderr, "rose_manager: cleanup: a Rose program is "
			"still attached (%s); detach first. Nothing was "
			"removed.\n", how);
		journal_log("refused cleanup pin_dir=%s: program attached "
			    "(%s); nothing removed", pin_dir, how);
		return 2;
	}

	/* cleanup is the one state-dependent command that
	 * does NOT hard-refuse on a corrupt or rolled-back state
	 * file: disposing of exactly that residue is its job, and
	 * its safety rests on the live-kernel probe above, never
	 * on the file (while a program is attached the probe has
	 * already refused). The condition is journaled here, and
	 * the archive below preserves the file verbatim. */
	{
		char err[256];

		if (st.present && st.integrity_failed) {
			journal_log("cleanup: the state file failed "
				    "its integrity check (%s); the "
				    "live-kernel probe reads detached, "
				    "so cleanup proceeds on the probe "
				    "and any archive preserves the file "
				    "verbatim (A27)", st.integrity_err);
			fprintf(stderr, "rose_manager: cleanup: note: "
				"the state file failed its integrity "
				"check (%s) (A27)\n", st.integrity_err);
		} else if (st.present &&
			   state_journal_behind(&st, err, sizeof(err))) {
			journal_log("cleanup: %s; the live-kernel "
				    "probe reads detached, so cleanup "
				    "proceeds on the probe and any "
				    "archive preserves the file "
				    "verbatim (A27)", err);
			fprintf(stderr, "rose_manager: cleanup: note: "
				"%s (A27)\n", err);
		}
	}

	/* A host cleanup has no authority over legacy tunnel state or accounts. */
	{
		const char *legacy[] = { vpn_path, vpn_state_tmp_path, vpn_key_path,
			vpn_provider_path, vpn_resolv_bak_path, vpn_tz_bak_path,
			vpn_timezone_bak_path };
		for (size_t k = 0; k < sizeof(legacy) / sizeof(*legacy); k++) {
			struct stat sb;
			if (lstat(legacy[k], &sb) == 0 || errno != ENOENT) {
				fprintf(stderr, "cleanup refused: preserve and migrate legacy VPN state at %s\n", legacy[k]);
				return 2;
			}
		}
	}

	/* Census of the residue, as found. */
	have_state = access(state_path, F_OK) == 0;
	snprintf(state_tmp, sizeof(state_tmp), "%s.tmp", state_path);
	have_state_tmp = access(state_tmp, F_OK) == 0;
	have_marker = access(marker_path, F_OK) == 0;
	for (i = 0; i < ROSE_N_MAP_PINS; i++) {
		snprintf(path, sizeof(path), "%s/%s", pin_dir,
			 rose_map_pin_names[i]);
		map_present[i] = access(path, F_OK) == 0;
		if (map_present[i]) {
			n_present++;
		} else {
			n_missing_maps++;
			if (missing_names[0])
				strncat(missing_names, ",",
					sizeof(missing_names) -
					strlen(missing_names) - 1);
			strncat(missing_names, rose_map_pin_names[i],
				sizeof(missing_names) -
				strlen(missing_names) - 1);
		}
	}
	for (i = 0; i < ROSE_N_LINK_PINS; i++) {
		snprintf(path, sizeof(path), "%s/%s", pin_dir,
			 rose_link_pin_names[i]);
		link_present[i] = access(path, F_OK) == 0;
		if (link_present[i])
			n_present++;
	}

	/* The archive root is derived here, before the no-op
	 * return, because retention pruning also runs when
	 * there is nothing new to archive. An underivable root
	 * leaves archive_root empty; the disposal path below
	 * treats that as the hard failure it always was, and the
	 * no-op path simply skips pruning. */
	{
		const char *slash = strrchr(state_path, '/');
		size_t dlen = slash ? (size_t)(slash - state_path) : 0;

		if (!slash || dlen == 0 ||
		    dlen + 16 >= sizeof(archive_root))
			archive_root[0] = '\0';
		else
			snprintf(archive_root, sizeof(archive_root),
				 "%.*s/archive", (int)dlen, state_path);
	}

	if (!have_state && !have_state_tmp && !have_marker &&
	    n_present == 0) {
		journal_log("receipt cleanup pin_dir=%s: nothing to clean "
			    "(no-op)", pin_dir);
		printf("cleanup: nothing to clean (pin_dir=%s)\n", pin_dir);
		if (archive_root[0])
			prune_cleanup_archives(archive_root);
		return 0;
	}

	/* Archive location: <archive root>/cleanup-<timestamp>,
	 * next to the state file and journal (the manager's runtime
	 * area), following the tree's timestamped-directory habit.
	 * The root was derived above, before the no-op return. */
	{
		time_t now = time(NULL);
		struct tm tmv;
		int suffix;

		if (archive_root[0] == '\0') {
			fprintf(stderr, "rose_manager: cleanup: cannot "
					"derive the archive location from %s\n",
					state_path);
			return 1;
		}
		localtime_r(&now, &tmv);
		for (suffix = 0; suffix < 100; suffix++) {
			if (suffix == 0)
				snprintf(archive_dir, sizeof(archive_dir),
					 "%s/cleanup-%04d%02d%02d-%02d%02d%02d",
					 archive_root, tmv.tm_year + 1900,
					 tmv.tm_mon + 1, tmv.tm_mday,
					 tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
			else
				snprintf(archive_dir, sizeof(archive_dir),
					 "%s/cleanup-%04d%02d%02d-%02d%02d%02d-%d",
					 archive_root, tmv.tm_year + 1900,
					 tmv.tm_mon + 1, tmv.tm_mday,
					 tmv.tm_hour, tmv.tm_min, tmv.tm_sec,
					 suffix);
			if (access(archive_dir, F_OK) != 0)
				break;
		}
		if (suffix >= 100) {
			fprintf(stderr, "rose_manager: cleanup: cannot "
				"find a free archive name under %s\n",
				archive_root);
			return 1;
		}
	}

	/* Journal-before-effect: the intent names the archive and
	 * the census. If it cannot be written and fsynced, nothing is
	 * archived and nothing is removed. */
	if (journal_log("intent cleanup archive=%s pin_dir=%s "
			"pins_present=%d pins_missing=%d state=%d "
			"state_tmp=%d marker=%d",
			archive_dir, pin_dir, n_present, n_missing_maps,
			have_state, have_state_tmp, have_marker) != 0) {
		fprintf(stderr, "rose_manager: cleanup: journal write "
			"failed; cleanup NOT performed (fail closed, A8)\n");
		return 1;
	}

	char state_dir[sizeof(archive_root)];
	snprintf(state_dir, sizeof(state_dir), "%s", archive_root);
	*strrchr(state_dir, '/') = '\0';
	int parent = open_rose_dir_at(AT_FDCWD, state_dir, STATE_DIR);
	int root = -1;
	if (parent >= 0) {
		if ((mkdirat(parent, "archive", 0700) == 0 || errno == EEXIST) &&
		    fsync(parent) == 0)
			root = open_rose_dir_at(parent, "archive", PRIVATE_DIR);
		close(parent);
	}
	if (root >= 0) {
		const char *name = strrchr(archive_dir, '/') + 1;
		if (mkdirat(root, name, 0700) == 0 && fsync(root) == 0)
			archive_fd = open_rose_dir_at(root, name, PRIVATE_DIR);
		close(root);
	}
	if (archive_fd < 0) {
		journal_log("cleanup FAILED archive=%s stage=mkdir: %s; "
			    "nothing removed", archive_dir,
			    strerror(errno));
		fprintf(stderr, "rose_manager: cleanup: cannot create "
			"archive dir %s: %s\n", archive_dir, strerror(errno));
		return 2;
	}

	/* Archive: manifest of the pins with their kernel identities,
	 * then verbatim copies of the state file and the marker. Any
	 * failure here aborts before anything is removed. */
	{
		FILE *mf;
		int aok = 1;

		int manifest = openat(archive_fd, "pins-manifest.txt",
				      O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
		mf = manifest < 0 ? NULL : fdopen(manifest, "w");
		if (!mf) {
			if (manifest >= 0)
				close(manifest);
			aok = 0;
		}
		if (aok) {
			time_t now = time(NULL);

			fprintf(mf, "cleanup archive %s\n", archive_dir);
			fprintf(mf, "time=%lld pin_dir=%s\n",
				(long long)now, pin_dir);
			if (st.present)
				fprintf(mf, "state=present prog_id=%u "
					"iface=%s (copy archived)\n",
					st.prog_id, st.iface);
			else
				fprintf(mf, "state=absent\n");
			fprintf(mf, "marker=%s\n",
				have_marker ? "present (copy archived)" :
					      "absent");
			for (i = 0; i < ROSE_N_MAP_PINS; i++) {
				if (!map_present[i]) {
					fprintf(mf, "pin %s MISSING\n",
						rose_map_pin_names[i]);
					continue;
				}
				snprintf(path, sizeof(path), "%s/%s",
					 pin_dir, rose_map_pin_names[i]);
				{
					int fd = bpf_obj_get(path);

					if (fd < 0) {
						fprintf(mf, "pin %s present, "
							"open failed\n",
							rose_map_pin_names[i]);
					} else {
						struct bpf_map_info mi = {};
						__u32 len = sizeof(mi);

						if (bpf_obj_get_info_by_fd(fd, &mi, &len) == 0)
							fprintf(mf, "pin %s map id=%u type=%u key_size=%u value_size=%u max_entries=%u\n",
								rose_map_pin_names[i],
								mi.id, mi.type,
								mi.key_size,
								mi.value_size,
								mi.max_entries);
						else
							fprintf(mf, "pin %s present, info failed\n",
								rose_map_pin_names[i]);
						close(fd);
					}
				}
			}
			for (i = 0; i < ROSE_N_LINK_PINS; i++) {
				if (!link_present[i]) {
					fprintf(mf, "pin %s absent\n",
						rose_link_pin_names[i]);
					continue;
				}
				snprintf(path, sizeof(path), "%s/%s",
					 pin_dir, rose_link_pin_names[i]);
				{
					int fd = bpf_obj_get(path);

					if (fd < 0) {
						fprintf(mf, "pin %s present, "
							"open failed\n",
							rose_link_pin_names[i]);
					} else {
						struct bpf_link_info li = {};
						__u32 len = sizeof(li);

						if (bpf_obj_get_info_by_fd(fd, &li, &len) == 0)
							fprintf(mf, "pin %s link id=%u prog_id=%u\n",
								rose_link_pin_names[i],
								li.id, li.prog_id);
						else
							fprintf(mf, "pin %s present, info failed\n",
								rose_link_pin_names[i]);
						close(fd);
					}
				}
			}
			if (fflush(mf) != 0 || fsync(fileno(mf)) != 0)
				aok = 0;
			if (fclose(mf) != 0)
				aok = 0;
		}
		if (aok && have_state && copy_file_bytes(state_path, archive_fd, "rose-state.txt"))
			aok = 0;
		if (aok && have_state_tmp && copy_file_bytes(state_tmp, archive_fd, "rose-state.txt.tmp"))
			aok = 0;
		if (aok && have_marker && copy_file_bytes(marker_path, archive_fd, "rose-coherence.applied"))
			aok = 0;
		if (fsync(archive_fd) != 0)
			aok = 0;
		if (close(archive_fd) != 0)
			aok = 0;
		if (!aok) {
			journal_log("cleanup FAILED archive=%s "
				    "stage=archive; nothing removed",
				    archive_dir);
			fprintf(stderr, "rose_manager: cleanup: archive "
				"step failed for %s; nothing removed\n",
				archive_dir);
			return 2;
		}
	}

	/* Removal, then verification of each removal. */
	for (i = 0; i < ROSE_N_MAP_PINS; i++) {
		if (!map_present[i])
			continue;
		snprintf(path, sizeof(path), "%s/%s", pin_dir,
			 rose_map_pin_names[i]);
		if (unlink(path) != 0 && errno != ENOENT)
			failed++;
		else if (access(path, F_OK) == 0)
			failed++;
		else
			removed_pins++;
	}
	for (i = 0; i < ROSE_N_LINK_PINS; i++) {
		if (!link_present[i])
			continue;
		snprintf(path, sizeof(path), "%s/%s", pin_dir,
			 rose_link_pin_names[i]);
		if (unlink(path) != 0 && errno != ENOENT)
			failed++;
		else if (access(path, F_OK) == 0)
			failed++;
		else
			removed_pins++;
	}
	if (have_state && unlink(state_path) != 0 && errno != ENOENT)
		failed++;
	if (have_state && access(state_path, F_OK) == 0)
		failed++;
	if (have_state_tmp && unlink(state_tmp) != 0 && errno != ENOENT)
		failed++;
	if (have_marker && unlink(marker_path) != 0 && errno != ENOENT)
		failed++;
	if (have_marker && access(marker_path, F_OK) == 0)
		failed++;

	/* The pin directory itself goes when cleanup emptied it (the
	 * hand procedure the soak runs used, verbatim). Foreign
	 * content is never removed; a directory retained for foreign
	 * content is journaled, not an error. */
	if (rmdir(pin_dir) == 0)
		dir_state = 1;
	else if (errno == ENOTEMPTY || errno == EEXIST)
		dir_state = 2;
	else if (errno == ENOENT)
		dir_state = 0;
	else
		failed++;

	journal_log("receipt cleanup archive=%s removed_pins=%d state=%d "
		    "marker=%d missing_maps=%s "
		    "pin_dir=%s%s",
		    archive_dir, removed_pins, have_state, have_marker,
		    n_missing_maps ? missing_names : "none",
		    dir_state == 1 ? "removed" :
		    dir_state == 2 ? "retained-foreign-content" : "absent",
		    failed ? " WITH FAILURES" : "");
	printf("cleanup: archived to %s; removed %d pins%s%s; pin dir %s\n",
	       archive_dir, removed_pins,
	       have_state ? ", state file" : "",
	       have_marker ? ", marker" : "",
	       dir_state == 1 ? "removed" :
	       dir_state == 2 ? "retained (foreign content)" : "absent");
	if (!failed && archive_root[0])
		prune_cleanup_archives(archive_root);
	return failed ? 2 : 0;
}


static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage:\n"
		"  %s load-attach --iface IF --obj OBJ --bundle BIN [--pin-dir DIR]\n"
		"       [--declare-native-v4 N] [--declare-native-v6 N]\n"
		"  %s apply --bundle BIN [--pin-dir DIR] [--prog-id N --prog-tag HEX]\n"
		"       [--allow-revision-regression] [--override --reason TEXT]\n"
		"  %s rotate --bundle BIN [--pin-dir DIR] "
		"[--allow-revision-regression] [--override --reason TEXT]\n"
		"  %s status [--pin-dir DIR]\n"
		"  %s detach --iface IF [--pin-dir DIR]\n"
		"  %s emergency-detach --iface IF [--pin-dir DIR]\n"
		"  %s cleanup [--pin-dir DIR] [--iface IF]\n"
		"  %s clear-latch\n"
		"  %s close-rotation-window [--pin-dir DIR]\n"
		"  %s watch [--pin-dir DIR] [--out FILE] [--interval SEC] "
		"[--iterations N] [--settings FILE]\n"
		"  %s epoch-of --profile-id N [--state-dir DIR]\n"
		"  global (any subcommand): [--journal FILE] [--state-dir DIR]\n",
		argv0, argv0, argv0, argv0, argv0, argv0, argv0,
		argv0, argv0, argv0, argv0);
}

static int experimental_command(const char *cmd)
{
	return strcmp(cmd, "enrol") == 0 ||
	       strcmp(cmd, "unenrol") == 0 ||
	       strcmp(cmd, "devices") == 0 ||
	       strcmp(cmd, "gw-attach") == 0 ||
	       strcmp(cmd, "gw-detach") == 0 ||
	       strcmp(cmd, "gw-status") == 0 ||
	       strcmp(cmd, "gw-rotate") == 0 ||
	       strcmp(cmd, "gw-uplink-on") == 0 ||
	       strcmp(cmd, "gw-uplink-off") == 0 ||
	       strcmp(cmd, "gw-uplink-status") == 0 ||
	       strcmp(cmd, "vpn-import") == 0 ||
	       strcmp(cmd, "vpn-up") == 0 ||
	       strcmp(cmd, "vpn-down") == 0 ||
	       strcmp(cmd, "vpn-status") == 0 ||
	       strcmp(cmd, "vpn-remove") == 0 ||
	       strcmp(cmd, "vpn-provision") == 0 ||
	       strcmp(cmd, "vpn-probe") == 0;
}


int main(int argc, char **argv)
{
	unsigned long parsed;
	const char *iface = NULL, *obj = NULL, *bundle = NULL;
	const char *pin_dir = ROSE_PIN_DIR_DEFAULT;
	const char *prog_tag = NULL;
	const char *watch_out = NULL;
	const char *watch_settings = NULL;
	uint32_t prog_id = 0;
	const char *cmd;
	int opt;
	int allow_regression = 0;
	const char *state_dir = NULL;
	int journal_given = 0;
	uint32_t want_profile_id = 0;
	int have_profile_id = 0;
	long watch_interval = 0, watch_iterations = 0;
	int decl_v4 = -1, decl_v6 = -1;
	int override_requested = 0;
	const char *override_reason = NULL;

	static struct option long_opts[] = {
		{ "iface", required_argument, NULL, 'i' },
		{ "obj", required_argument, NULL, 'o' },
		{ "bundle", required_argument, NULL, 'b' },
		{ "pin-dir", required_argument, NULL, 'p' },
		{ "prog-id", required_argument, NULL, 'P' },
		{ "profile-id", required_argument, NULL, 'd' },
		{ "prog-tag", required_argument, NULL, 'T' },
		{ "journal", required_argument, NULL, 'j' },
		{ "state-dir", required_argument, NULL, 1003 },
		{ "allow-revision-regression", no_argument, NULL, 'R' },
		{ "out", required_argument, NULL, 'O' },
		{ "interval", required_argument, NULL, 'I' },
		{ "iterations", required_argument, NULL, 'n' },
		{ "settings", required_argument, NULL, 'S' },
		{ "declare-native-v4", required_argument, NULL, 1001 },
		{ "declare-native-v6", required_argument, NULL, 1002 },
		{ "override", no_argument, NULL, 1011 },
		{ "reason", required_argument, NULL, 1012 },
		{ NULL, 0, NULL, 0 },
	};

	if (argc < 2) {
		usage(argv[0]);
		return 1;
	}
	cmd = argv[1];

	/* Re-parse from argv[1] so getopt sees the subcommand options. */
	optind = 2;
	while ((opt = getopt_long(argc, argv, "i:o:b:p:P:T:j:RO:I:n:d:S:",
				  long_opts, NULL)) != -1) {
		switch (opt) {
		case 'i': iface = optarg; break;
		case 'o': obj = optarg; break;
		case 'b': bundle = optarg; break;
		case 'p': pin_dir = optarg; break;
		case 'd':
			if (parse_unsigned_arg(optarg, UINT32_MAX, &parsed)) { usage(argv[0]); return 1; }
			want_profile_id = parsed;
			have_profile_id = 1;
			break;
		case 'P': if (parse_unsigned_arg(optarg, UINT32_MAX, &parsed)) { usage(argv[0]); return 1; }
			prog_id = parsed; break;
		case 'T': prog_tag = optarg; break;
		case 'j': journal_path = optarg; journal_given = 1; break;
		case 'R': allow_regression = 1; break;
		case 'O': watch_out = optarg; break;
		case 'I': if (parse_unsigned_arg(optarg, 2147483647UL, &parsed)) { usage(argv[0]); return 1; }
			watch_interval = parsed; break;
		case 'n': if (parse_unsigned_arg(optarg, 2147483647UL, &parsed)) { usage(argv[0]); return 1; }
			watch_iterations = parsed; break;
		case 'S': watch_settings = optarg; break;
		case 1001:
			if (parse_unsigned_arg(optarg, 255, &parsed)) { usage(argv[0]); return 1; }
			decl_v4 = parsed;
			if (decl_v4 < 1 || decl_v4 > 255) {
				fprintf(stderr, "rose_manager: "
					"--declare-native-v4 must be "
					"1..255\n");
				return 1;
			}
			break;
		case 1003: state_dir = optarg; break;
		case 1011: override_requested = 1; break;
		case 1012: override_reason = optarg; break;
		case 1002:
			if (parse_unsigned_arg(optarg, 255, &parsed)) { usage(argv[0]); return 1; }
			decl_v6 = parsed;
			if (decl_v6 < 1 || decl_v6 > 255) {
				fprintf(stderr, "rose_manager: "
					"--declare-native-v6 must be "
					"1..255\n");
				return 1;
			}
			break;
		default: usage(argv[0]); return 1;
		}
	}

	if (experimental_command(cmd)) {
		fprintf(stderr,
			"rose_manager: command '%s' is unavailable in the "
			"host-only build; no experimental manager is shipped\n", cmd);
		return 2;
	}
	if (!state_dir)
		state_dir = getenv("ROSE_STATE_DIR");
	if (apply_state_dir(state_dir ? state_dir : "/var/lib/rose", journal_given) != 0)
		return 1;




	umask(0077); /* pins and journal default to owner-only */
	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

	/* Mutating subcommands: single-writer flock + UNCERTAIN
	 * latch check before anything else. status is read-only
	 * and exempt; clear-latch is the explicit latch remedy. */
	if (strcmp(cmd, "load-attach") == 0 || strcmp(cmd, "apply") == 0 ||
	    strcmp(cmd, "rotate") == 0 ||
	    strcmp(cmd, "detach") == 0 || strcmp(cmd, "clear-latch") == 0 ||
	    strcmp(cmd, "close-rotation-window") == 0 ||
	    strcmp(cmd, "cleanup") == 0 ||
	    strcmp(cmd, "emergency-detach") == 0) {
		if (manager_lock() != 0) {
			fprintf(stderr, "rose_manager: cannot take manager "
					"lock %s: %s\n", lock_path,
					strerror(errno));
			return 1;
		}
	}
	if (strcmp(cmd, "clear-latch") == 0) {
		if (!latch_is_set()) {
			printf("clear-latch: no latch set\n");
			return 0;
		}
		/* fail closed. Clearing the latch is a mutation and
		 * is journal-before-effect like every other: if the
		 * journal record cannot be written and fsynced, the
		 * latch stays set and the operator retries, rather
		 * than the one audit entry for the clear being lost. */
		if (journal_log("UNCERTAIN latch cleared by operator") != 0) {
			fprintf(stderr,
				"rose_manager: journal write failed; latch "
				"NOT cleared (fail closed, A8/A31)\n");
			return 1;
		}
		if (unlink(latch_path) != 0) {
			fprintf(stderr, "rose_manager: cannot clear latch: "
					"%s\n", strerror(errno));
			return 1;
		}
		printf("clear-latch: latch cleared (journaled). Inspect "
		       "the bundle map with status before mutating.\n");
		return 0;
	}
	if (strcmp(cmd, "load-attach") == 0 || strcmp(cmd, "apply") == 0 ||
	    strcmp(cmd, "rotate") == 0 || strcmp(cmd, "detach") == 0 ||
	    strcmp(cmd, "cleanup") == 0 ||
	    strcmp(cmd, "close-rotation-window") == 0) {
		if (latch_check(cmd) != 0)
			return 4;
	}
	/* emergency-detach is deliberately NOT in the latch_check
	 * set above (EXT-AUDIT-3a): it is the identity-checked stop
	 * that must work WHILE the latch is set. It holds the lock
	 * like every mutation and verifies the full binding before
	 * any effect; it never clears the latch. */

	if (strcmp(cmd, "load-attach") == 0) {
		if (!iface || !obj || !bundle) {
			usage(argv[0]);
			return 1;
		}
		return cmd_load_attach(iface, obj, bundle, pin_dir,
				       allow_regression, decl_v4, decl_v6);
	}
	if (strcmp(cmd, "apply") == 0) {
		if (!bundle) {
			usage(argv[0]);
			return 1;
		}
		return cmd_apply(bundle, pin_dir, prog_id, prog_tag,
				 allow_regression, override_requested, override_reason);
	}
	if (strcmp(cmd, "rotate") == 0) {
		if (!bundle) {
			usage(argv[0]);
			return 1;
		}
		return cmd_rotate(bundle, pin_dir, allow_regression,
				  override_requested, override_reason);
	}
	if (strcmp(cmd, "epoch-of") == 0) {
		/* Read-only (like status): print the recorded rotation
		 * epoch for a profile, or "none" when the state file
		 * has no record. rose_rotate.sh reads this to choose
		 * the next epoch; the manager remains the only
		 * writer of the counter. */
		struct rose_state st;
		int k;

		if (!have_profile_id) {
			usage(argv[0]);
			return 1;
		}
		state_load(&st);
		if (state_refuse_untrusted("epoch-of", &st) != 0)
			return 2;
		for (k = 0; k < st.nprof; k++) {
			if (st.prof_id[k] == want_profile_id) {
				printf("%llu\n",
				       (unsigned long long)st.prof_epoch[k]);
				return 0;
			}
		}
		printf("none\n");
		return 0;
	}
	if (strcmp(cmd, "close-rotation-window") == 0)
		return cmd_close_rotation_window(pin_dir);
	if (strcmp(cmd, "status") == 0)
		return cmd_status(pin_dir);
	if (strcmp(cmd, "watch") == 0)
		return cmd_watch(pin_dir, watch_out, watch_interval,
				 watch_iterations, watch_settings);
	if (strcmp(cmd, "detach") == 0) {
		if (!iface) {
			usage(argv[0]);
			return 1;
		}
		return cmd_detach(iface, pin_dir);
	}
	if (strcmp(cmd, "emergency-detach") == 0) {
		if (!iface) {
			usage(argv[0]);
			return 1;
		}
		return cmd_emergency_detach(iface, pin_dir);
	}
	if (strcmp(cmd, "cleanup") == 0)
		return cmd_cleanup(iface, pin_dir);
	usage(argv[0]);
	return 1;
}