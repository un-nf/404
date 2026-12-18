#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "rose_state.h"
#include "rose_input.h"
#include "sha256.h"

/* Journal-before-effect (plan section 11 item 5, scoped; adversary
 * A7/A8 hardening): every attach/detach/apply writes its intent to the
 * journal and fsyncs BEFORE the effect, and writes a receipt after the
 * effect is verified. A crash between the two leaves an intent without
 * a receipt, which is exactly the state a recovery pass needs to see.
 *
 * The journal FAILS CLOSED: journal_log returns an error and the
 * caller must abort the effect if the intent record cannot be written
 * and fsynced. The journal lives under /root (0700) and is created
 * mode 0600. The previous implementation failed silently; that was
 * journal-before-effect failing open.
 *
 * The UNCERTAIN latch is durable: a file on disk, set BEFORE the
 * manager exits on a readback mismatch, journaled at set time, and
 * checked by every mutating subcommand. Clearing it is an explicit
 * operator action (clear-latch) after inspecting state, never an
 * automatic side effect of a later success. */
const char *journal_path =
	"/var/lib/rose/rose-journal.log";
char state_path[1024] =
	"/var/lib/rose/rose-state.txt";
char latch_path[1024] =
	"/var/lib/rose/rose-uncertain.latch";
char lock_path[1024] =
	"/var/lib/rose/rose-manager.lock";
/* Coherence marker (C-A4): written by rose_cohere.sh after every
 * successful coherence application, next to the manager state.
 * Records the v4 default TTL coherence stamped (from the
 * verifier-derived values), so a later native-initial measurement
 * can tell the genuine host default from the Rose coherence stamp. */
char marker_path[1024] =
	"/var/lib/rose/rose-coherence.applied";
/* GW-1: the gateway device table's path, defined with the device
 * table code below and relocated by apply_state_dir above it. */
char devices_path[1024] =
	"/var/lib/rose/rose-devices.txt";
/* VPN phase V1: the tunnel state, key, and resolver-backup
 * paths, defined with the VPN section below and relocated by
 * apply_state_dir beside the other runtime paths. */
char vpn_path[1024] =
	"/var/lib/rose/rose-vpn.txt";
char vpn_state_tmp_path[1024] =
	"/var/lib/rose/rose-vpn.txt.tmp";
char vpn_key_path[1024] =
	"/var/lib/rose/rose-vpn.key";
char vpn_resolv_bak_path[1024] =
	"/var/lib/rose/rose-vpn.resolv.bak";
char vpn_provider_path[1024] =
	"/var/lib/rose/rose-vpn.provider";
char vpn_tz_bak_path[1024] =
	"/var/lib/rose/rose-vpn.tz.bak";
char vpn_timezone_bak_path[1024] =
	"/var/lib/rose/rose-vpn.timezone.bak";

/* --state-dir (DISTRO-A8 proper fix; adversary A90): relocate every
 * runtime path above under one directory: state, latch, lock,
 * marker, the journal DEFAULT, and (by derivation from the state
 * file's directory, in cmd_cleanup) the cleanup archive root. The
 * packaged image passes --state-dir /var/lib/rose and needs no
 * symlink shim. With the flag absent the compiled default is
 * /var/lib/rose; the ROSE_STATE_DIR environment variable, when
 * set, supplies the state directory instead (the test suites use
 * it to keep state inside the checkout). An explicit --state-dir
 * wins over the environment. An explicit --journal still wins over the
 * relocated journal default, in either argument order. The state
 * directory is NOT created: a missing directory fails closed at the
 * lock/journal open, like any other unwritable path. Two
 * managers pointed at different state dirs are different state
 * universes and deliberately do not exclude each other. */
static int sync_record_parent(const char *path)
{
	char dir[4096];
	if (strlen(path) >= sizeof(dir))
		return -1;
	strcpy(dir, path);
	char *slash = strrchr(dir, '/');
	if (slash)
		*slash = 0;
	int fd = open(!slash ? "." : slash == dir ? "/" : dir,
		      O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return -1;
	int result = fsync(fd);
	return close(fd) ? -1 : result;
}

static char journal_statedir[1024];

int apply_state_dir(const char *dir, int journal_given)
{
	size_t dlen = strlen(dir);

	while (dlen > 1 && dir[dlen - 1] == '/')
		dlen--;
	/* Longest suffix is "/rose-uncertain.latch" (21 chars). */
	if (dlen == 0 || dlen + 24 >= sizeof(state_path)) {
		fprintf(stderr, "rose_manager: --state-dir '%s' is "
			"empty or too long\n", dir);
		return -1;
	}
	char checked[sizeof(state_path)];
	struct stat st;
	snprintf(checked, sizeof(checked), "%.*s", (int)dlen, dir);
	if (lstat(checked, &st) || !S_ISDIR(st.st_mode) ||
	    st.st_uid != geteuid() || (st.st_mode & 0022)) {
		fprintf(stderr, "rose_manager: unsafe or missing state directory %s (owner must match and no group/other writes)\n", checked);
		return -1;
	}
	snprintf(state_path, sizeof(state_path), "%.*s/rose-state.txt",
		 (int)dlen, dir);
	snprintf(latch_path, sizeof(latch_path),
		 "%.*s/rose-uncertain.latch", (int)dlen, dir);
	snprintf(lock_path, sizeof(lock_path), "%.*s/rose-manager.lock",
		 (int)dlen, dir);
	snprintf(marker_path, sizeof(marker_path),
		 "%.*s/rose-coherence.applied", (int)dlen, dir);
	snprintf(devices_path, sizeof(devices_path),
		 "%.*s/rose-devices.txt", (int)dlen, dir);
	snprintf(vpn_path, sizeof(vpn_path),
		 "%.*s/rose-vpn.txt", (int)dlen, dir);
	snprintf(vpn_state_tmp_path, sizeof(vpn_state_tmp_path),
		 "%.*s/rose-vpn.txt.tmp", (int)dlen, dir);
	snprintf(vpn_key_path, sizeof(vpn_key_path),
		 "%.*s/rose-vpn.key", (int)dlen, dir);
	snprintf(vpn_resolv_bak_path, sizeof(vpn_resolv_bak_path),
		 "%.*s/rose-vpn.resolv.bak", (int)dlen, dir);
	snprintf(vpn_provider_path, sizeof(vpn_provider_path),
		 "%.*s/rose-vpn.provider", (int)dlen, dir);
	snprintf(vpn_tz_bak_path, sizeof(vpn_tz_bak_path),
		 "%.*s/rose-vpn.tz.bak", (int)dlen, dir);
	snprintf(vpn_timezone_bak_path, sizeof(vpn_timezone_bak_path),
		 "%.*s/rose-vpn.timezone.bak", (int)dlen, dir);
	if (!journal_given) {
		snprintf(journal_statedir, sizeof(journal_statedir),
			 "%.*s/rose-journal.log", (int)dlen, dir);
		journal_path = journal_statedir;
	}
	return 0;
}

int journal_log(const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	int fd, n;
	fd = open_regular_file(journal_path, O_WRONLY | O_CREAT | O_APPEND);
	if (fd < 0)
		return -1;
	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0 || (size_t)n >= sizeof(buf) || dprintf(fd, "%lld %s\n", (long long)time(NULL), buf) < 0 ||
	    fsync(fd) != 0) {
		close(fd);
		return -1;
	}
	return close(fd) ? -1 : sync_record_parent(journal_path);
}

int latch_is_set(void)
{
	struct stat st;

	return lstat(latch_path, &st) == 0 || errno != ENOENT;
}

int latch_set(const char *why)
{
	int fd = open_regular_file(latch_path, O_WRONLY | O_CREAT);

	if (fd < 0)
		return -1;
	int failed = ftruncate(fd, 0) != 0 ||
		dprintf(fd, "%lld %s\n", (long long)time(NULL), why) < 0 ||
		fsync(fd) != 0;
	if (close(fd) != 0 || failed || sync_record_parent(latch_path))
		return -1;
	/* the journal write is part of setting the latch, not a
	 * courtesy copy. If it fails, say so loudly and report failure;
	 * the latch FILE is still the durable record (latch_is_set only
	 * tests for its existence), but the caller must not believe the
	 * audit trail is complete when it is not. */
	if (journal_log("UNCERTAIN latch set: %s", why) != 0) {
		fprintf(stderr,
			"rose_manager: WARNING: latch set at %s but its "
			"journal record could not be written\n", latch_path);
		return -1;
	}
	return 0;
}

/* Every mutating subcommand calls this first. */
int latch_check(const char *cmd)
{
	if (latch_is_set()) {
		fprintf(stderr,
			"rose_manager: UNCERTAIN latch is set (%s). A previous "
			"mutation could not be verified. Inspect state, then "
			"clear explicitly with: rose_manager clear-latch\n",
			latch_path);
		journal_log("refused %s: UNCERTAIN latch set", cmd);
		return -1;
	}
	return 0;
}

/* Single-writer lock: all mutating subcommands hold an flock on
 * the lockfile for their whole run, so two manager invocations cannot
 * interleave a write and a readback. */
static int lock_fd = -1;
int manager_lock(void)
{
	lock_fd = open_regular_file(lock_path, O_RDWR | O_CREAT);
	if (lock_fd < 0)
		return -1;
	if (flock(lock_fd, LOCK_EX) != 0) {
		close(lock_fd);
		lock_fd = -1;
		return -1;
	}
	return 0;
}

/* Attach/bundle state file: written by load-attach, read by
 * apply/detach. Records the program identity (ID + tag), the boot it
 * belongs to, and per-profile (revision, epoch, digest) high-water
 * marks so apply can enforce identity binding and monotonicity
 * without trusting the bundle file alone. The digest in a bundle is
 * self-asserted; what the manager actually verifies is CONSISTENCY:
 * the same (profile, revision, epoch) triple must always carry the
 * same digest, and neither the revision nor the epoch may ever go
 * backwards without an explicit operator override (A4, re-keyed by
 * A50). Binding a digest to a real source profile is the Phase 2
 * generator's job; the joint-wiring fix batch added the binding
 * this comment used to defer: rose_gen pins the slice it drew
 * from (--expect-slice-sha256) and records the draw's provenance
 * in the settings meta, and the manager authenticates the
 * settings against the bundle, records the provenance per
 * profile (prof_prov/prof_slice below), and gates non-derived
 * bundles under an identity secret behind a journaled operator
 * override. The digest in the state file remains self-asserted;
 * what changed is that the record now also says HOW the values
 * the digest covers arrived.
 *
 * A27 (Phase 4): the file itself is authenticated. state_save
 * appends an integrity trailer, "state_digest=<32 hex>": the
 * first 16 bytes of SHA-256 over every preceding byte, the house
 * construction (the settings digest is the same pattern over its
 * canonical form). state_load verifies the trailer on EVERY load
 * and parses only the digested content. A missing or mismatching
 * trailer marks the state integrity_failed: the identity fields
 * stay parsed (emergency-detach's pin reconciliation names the
 * discrepancy from them, A70), but the fields ungated readers
 * consume (recorded natives, the netns binding) are voided, and
 * every state-dependent command refuses at the gate
 * (state_refuse_untrusted) before trusting a field. The digest
 * cannot catch a ROLLED-BACK file (an older state with a valid
 * digest of its own), so the gate also cross-checks the loaded
 * (revision, epoch) high-water marks against the journal's
 * receipt history (state_journal_behind): the journal is
 * append-only and already records every verified apply, rotate,
 * and load-attach. What the pair proves, and what it does not,
 * is recorded with the batch in BUILDLOG. */

static void state_init(struct rose_state *s)
{
	memset(s, 0, sizeof(*s));
	s->native_v4 = -1;
	s->native_v6 = -1;
	snprintf(s->boot_id, sizeof(s->boot_id), "?");
}

int state_load(struct rose_state *s)
{
	char line[256];
	char *raw = NULL;
	long rawlen = 0, content_len = 0;
	int have_trailer = 0;
	int fd = open_regular_file(state_path, O_RDONLY);
	FILE *f;

	state_init(s);
	if (fd < 0 && errno == ENOENT)
		return 0;
	s->present = 1;
	f = fd < 0 ? NULL : fdopen(fd, "r");
	if (!f) {
		snprintf(s->integrity_err, sizeof(s->integrity_err),
			 "cannot open state as a regular file: %s", strerror(errno));
		s->integrity_failed = 1;
		if (fd >= 0)
			close(fd);
		return 0;
	}
	/* read the whole file and verify the integrity trailer
	 * BEFORE parsing anything from it. The trailer is the last
	 * line, "state_digest=<32 hex>": the first 16 bytes of
	 * SHA-256 over every preceding byte. state_save composes
	 * the file as one buffer so the digested bytes are exactly
	 * the bytes on disk. */
	if (fseek(f, 0, SEEK_END) != 0 || (rawlen = ftell(f)) < 0 ||
	    fseek(f, 0, SEEK_SET) != 0) {
		snprintf(s->integrity_err, sizeof(s->integrity_err),
			 "the state file cannot be sized or read");
		s->integrity_failed = 1;
		fclose(f);
		goto out;
	}
	if (rawlen > (1L << 20)) {
		snprintf(s->integrity_err, sizeof(s->integrity_err),
			 "the state file is implausibly large (%ld bytes)",
			 rawlen);
		s->integrity_failed = 1;
		fclose(f);
		goto out;
	}
	raw = malloc((size_t)rawlen + 1);
	if (!raw) {
		snprintf(s->integrity_err, sizeof(s->integrity_err),
			 "out of memory reading the state file");
		s->integrity_failed = 1;
		fclose(f);
		goto out;
	}
	if (rawlen > 0 &&
	    fread(raw, 1, (size_t)rawlen, f) != (size_t)rawlen) {
		snprintf(s->integrity_err, sizeof(s->integrity_err),
			 "the state file could not be read in full");
		s->integrity_failed = 1;
		fclose(f);
		goto out;
	}
	fclose(f);
	f = NULL;
	raw[rawlen] = '\0';
	content_len = rawlen;
	if (rawlen >= 2 && raw[rawlen - 1] == '\n') {
		long ls = rawlen - 2;

		while (ls > 0 && raw[ls - 1] != '\n')
			ls--;
		if (strncmp(raw + ls, "state_digest=", 13) == 0 &&
		    rawlen - ls - 1 == 13 + 32) {
			uint8_t want[16], got[32];
			int i, okhex = 1;

			for (i = 0; i < 16; i++)
				if (hex_decode_byte(raw + ls + 13 + i * 2,
						    &want[i]) != 0)
					okhex = 0;
			if (okhex) {
				have_trailer = 1;
				content_len = ls;
				rose_sha256((const uint8_t *)raw,
					    (size_t)content_len, got);
				if (memcmp(got, want, 16) != 0) {
					snprintf(s->integrity_err,
						 sizeof(s->integrity_err),
						 "state digest mismatch: the "
						 "file was edited or corrupted "
						 "after it was written");
					s->integrity_failed = 1;
				}
			}
		}
	}
	if (!have_trailer) {
		snprintf(s->integrity_err, sizeof(s->integrity_err),
			 "the state file carries no integrity digest "
			 "(a pre-A27 file, or the digest trailer was "
			 "stripped)");
		s->integrity_failed = 1;
	}
	/* Parse only the digested content. */
	{
		FILE *mf = fmemopen(raw, (size_t)content_len, "r");

		if (mf) {
			while (fgets(line, sizeof(line), mf)) {
				unsigned int id;
				char tag_hex[24];
				int nv;

				if (sscanf(line, "prog_id=%u", &id) == 1)
					s->prog_id = id;
				else if (sscanf(line, "prog_tag=%23s",
						tag_hex) == 1 &&
					 strlen(tag_hex) == 16) {
					int i;

					for (i = 0; i < 8; i++)
						hex_decode_byte(tag_hex +
								i * 2,
								&s->prog_tag[i]);
					s->has_tag = 1;
				} else if (sscanf(line, "netns_ino=%lu",
						  &s->netns_ino) == 1) {
				} else if (sscanf(line, "boot_id=%63s",
						  s->boot_id) == 1) {
				} else if (sscanf(line, "iface=%63s",
						  s->iface) == 1) {
				} else if (sscanf(line, "obj_path=%511s",
						  s->obj_path) == 1) {
				} else if (sscanf(line, "native_v4=%d",
						  &nv) == 1) {
					s->native_v4 = nv;
				} else if (sscanf(line, "native_v6=%d",
						  &nv) == 1) {
					s->native_v6 = nv;
				} else if (strncmp(line, "profile ", 8) == 0 &&
					   s->nprof < ROSE_STATE_MAX_PROFILES) {
					/* Three formats: current
					 * "profile <id> <rev> <epoch>
					 * <digest-hex>", the pre-A50
					 * "profile <id> <rev> <digest-hex>",
					 * and the joint-wiring extension
					 * of the current form with one or
					 * two trailing tokens: the
					 * recorded provenance mode and,
					 * when the generation carried one,
					 * the slice hash. A legacy line
					 * loads with epoch := revision,
					 * which is the value pre-A50
					 * bundles effectively used (the
					 * generator defaulted the epoch
					 * to the revision), so
					 * monotonicity continues unbroken
					 * across the format change; a
					 * line without provenance tokens
					 * loads with provenance unrecorded.
					 * Tokenize rather than sscanf: a
					 * digest beginning with digits
					 * would partially parse as an
					 * epoch. */
					char copy[256];
					char *tok[8];
					char *save = NULL;
					int nt = 0;
					char *t;

					snprintf(copy, sizeof(copy), "%s",
						 line);
					for (t = strtok_r(copy, " \t\n",
							  &save);
					     t && nt < 8;
					     t = strtok_r(NULL, " \t\n",
							  &save))
						tok[nt++] = t;
					{
						int di = (nt == 4) ? 3 : 4;

						if (nt >= 4 && nt <= 7 &&
						    strlen(tok[di]) == 32) {
							int i, k = s->nprof++;

							s->prof_id[k] =
								(uint32_t)strtoul(tok[1],
										  NULL,
										  10);
							s->prof_rev[k] =
								(uint32_t)strtoul(tok[2],
										  NULL,
										  10);
							s->prof_epoch[k] = nt == 4
								? s->prof_rev[k]
								: strtoull(tok[3],
									   NULL, 10);
							for (i = 0; i < 16; i++)
								hex_decode_byte(tok[di] + i * 2,
										&s->prof_digest[k][i]);
							if (nt >= 6 &&
							    (strcmp(tok[5], "derived-from-secret") == 0 ||
							     strcmp(tok[5], "explicit-slice") == 0 ||
							     strcmp(tok[5], "unknown") == 0))
								snprintf(s->prof_prov[k],
									 sizeof(s->prof_prov[k]),
									 "%s", tok[5]);
							if (nt >= 7 &&
							    strlen(tok[6]) == 64) {
								int okhex = 1;
								uint8_t scratch;

								for (i = 0; i < 32 && okhex; i++)
									if (hex_decode_byte(tok[6] + i * 2,
											    &scratch) != 0)
										okhex = 0;
								if (okhex)
									snprintf(s->prof_slice[k],
										 sizeof(s->prof_slice[k]),
										 "%s", tok[6]);
							}
						}
					}
				}
			}
			fclose(mf);
		}
	}
out:
	if (s->integrity_failed) {
		/* The fields ungated readers consume are voided so
		 * nothing silently trusts them: the recorded natives
		 * (membership decisions read them) and the netns
		 * binding (watch's namespace check). The identity
		 * fields stay parsed-but-flagged: every consumer of
		 * those either passes the A27 gate first or, in
		 * emergency-detach, verifies them against the pins
		 * and names the discrepancy. */
		s->native_v4 = -1;
		s->native_v6 = -1;
		s->netns_ino = 0;
	}
	free(raw);
	return 0;
}

int state_save(const struct rose_state *s)
{
	char tmp_path[1100];
	char hex[40];
	FILE *f;
	int fd, k;

#ifdef ROSE_FAULT_INJECT_READBACK
	/* TEST-ONLY BUILD (make fault-manager): when the
	 * environment variable ROSE_FAULT_STATE_SAVE is set, the
	 * save fails, so the A55 latch branches in cmd_apply and
	 * cmd_rotate execute for real. A genuine save failure after
	 * a verified write cannot be induced from outside the
	 * manager on demand; same pattern as ROSE_FAULT_READBACK
	 * above. The production binary is never built with this
	 * define. */
	if (getenv("ROSE_FAULT_STATE_SAVE")) {
		fprintf(stderr, "rose_manager: FAULT INJECTION "
			"(test build): state save failing\n");
		return -1;
	}
#endif
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.XXXXXX", state_path);
	/* the file is composed as ONE memory buffer first, so
	 * the integrity trailer state_load verifies is a digest of
	 * exactly the bytes that precede it on disk. The
	 * EXT-AUDIT-3b discipline is unchanged and now applies to
	 * the buffer's single write: every fprintf into the
	 * memstream, the memstream close, the temp-file write,
	 * fflush, fsync, and fclose are checked, and a failure
	 * unlinks the temp file and returns -1, which is exactly
	 * the failure the A55 call sites already handle (journal
	 * UNCERTAIN, latch set, exit 3). The old code ignored the
	 * write returns and renamed whatever landed, so a failing
	 * persistence could rename a truncated state into place
	 * while the callers' latch path never fired. */
	{
		char *buf = NULL;
		size_t buflen = 0;
		FILE *ms = open_memstream(&buf, &buflen);
		int werr = 0;

		if (!ms)
			return -1;
		if (fprintf(ms, "prog_id=%u\n", s->prog_id) < 0)
			werr = 1;
		if (!werr && s->has_tag) {
			hex_encode(s->prog_tag, 8, hex);
			if (fprintf(ms, "prog_tag=%s\n", hex) < 0)
				werr = 1;
		}
		if (!werr && fprintf(ms, "boot_id=%s\n", s->boot_id) < 0)
			werr = 1;
		if (!werr && s->netns_ino &&
		    fprintf(ms, "netns_ino=%lu\n", s->netns_ino) < 0)
			werr = 1;
		if (!werr && fprintf(ms, "iface=%s\n", s->iface) < 0)
			werr = 1;
		if (!werr && s->obj_path[0] &&
		    fprintf(ms, "obj_path=%s\n", s->obj_path) < 0)
			werr = 1;
		if (!werr && s->native_v4 >= 0 &&
		    fprintf(ms, "native_v4=%d\n", s->native_v4) < 0)
			werr = 1;
		if (!werr && s->native_v6 >= 0 &&
		    fprintf(ms, "native_v6=%d\n", s->native_v6) < 0)
			werr = 1;
		for (k = 0; k < s->nprof && !werr; k++) {
			hex_encode(s->prof_digest[k], 16, hex);
			if (fprintf(ms, "profile %u %u %llu %s",
				    s->prof_id[k], s->prof_rev[k],
				    (unsigned long long)s->prof_epoch[k],
				    hex) < 0)
				werr = 1;
			/* Provenance rides as trailing tokens on
			 * the same line (the A50 epoch extension's
			 * pattern): written only when recorded, so
			 * a profile no provenance-aware verb has
			 * touched keeps its line byte-identical. */
			if (!werr && s->prof_prov[k][0] &&
			    fprintf(ms, " %s", s->prof_prov[k]) < 0)
				werr = 1;
			if (!werr && s->prof_prov[k][0] &&
			    s->prof_slice[k][0] &&
			    fprintf(ms, " %s", s->prof_slice[k]) < 0)
				werr = 1;
			if (!werr && fprintf(ms, "\n") < 0)
				werr = 1;
		}
		if (fclose(ms) != 0)
			werr = 1;
		if (werr) {
			free(buf);
			return -1;
		}
		{
			uint8_t dig[32];

			rose_sha256((const uint8_t *)buf, buflen, dig);
			hex_encode(dig, 16, hex);
		}
		fd = mkostemp(tmp_path, O_CLOEXEC);
		f = fd < 0 ? NULL : fdopen(fd, "w");
		if (!f) {
			if (fd >= 0) {
				close(fd);
				unlink(tmp_path);
			}
			free(buf);
			return -1;
		}
		werr = 0;
		if (buflen > 0 && fwrite(buf, 1, buflen, f) != buflen)
			werr = 1;
		if (!werr && fprintf(f, "state_digest=%s\n", hex) < 0)
			werr = 1;
		if (!werr && fflush(f) != 0)
			werr = 1;
		if (!werr && fsync(fileno(f)) != 0)
			werr = 1;
		if (fclose(f) != 0)
			werr = 1;
		free(buf);
		if (werr) {
			unlink(tmp_path);
			return -1;
		}
	}
	if (rename(tmp_path, state_path) != 0) {
		unlink(tmp_path);
		return -1;
	}
	char *last_slash = strrchr(tmp_path, '/');
	const char *parent = ".";
	if (last_slash != NULL) {
		*last_slash = '\0';
		parent = last_slash == tmp_path ? "/" : tmp_path;
	}
	fd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		return -1;
	int result = fsync(fd);
	if (close(fd) != 0)
		return -1;
	return result;
}

/* A27 rollback cross-check. The integrity trailer proves the
 * state file is a file the manager wrote, byte for byte; it
 * cannot prove it is the LATEST such file. An older state
 * restored over the current one carries a valid digest of its
 * own, and with it the revision and epoch high-water marks
 * regress, the detach tag reverts, and the boot binding
 * reverts. The journal is the second record: append-only, and
 * every verified apply, rotate, and load-attach writes a
 * receipt carrying (profile, revision, epoch). This check
 * scans the journal for the current state lifetime (receipts
 * after the last "state created by load-attach" marker, which
 * load-attach journals when it creates a state file; for a
 * journal that predates the marker, the whole journal) and
 * reports the state BEHIND when any recorded profile's
 * high-water exceeds the state's.
 *
 * One correction the scan reads: an A55 "state save failed
 * after verified ..." line cancels the receipt for the write
 * it names, because that receipt's state save is journaled as
 * never having landed; without it a single failed save would
 * leave the journal permanently ahead of a state the operator
 * can still heal by retrying (the EA3b cell is exactly this
 * case). The cancellation is precise (2-R1): the failure line
 * carries profile_id=, and it cancels only that profile's
 * most recent preceding receipt, of the same kind, at the
 * same revision (and epoch, for rotate), and only when that
 * receipt is the one that set the profile's current water;
 * the water falls back to what it was immediately before
 * that receipt. The pre-2-R1 rule lowered every water
 * standing at the failed revision, which let a rolled-back
 * state for an uninvolved profile pass behind its own
 * journal-recorded verified write.
 *
 * Boundaries, stated once here and in BUILDLOG: the check
 * reads the journal at journal_path; a deleted or truncated
 * journal yields no evidence and the check passes (that case
 * is bounded by the attached-but-stateless anomaly, the pin
 * recovery surface, and the packaged epoch counter, not by
 * this check). Receipts written before the profile= format
 * (pre-A27 builds) carry no profile id; they contribute a
 * legacy revision high-water compared against the state's
 * maximum revision. An operator regression override receipt
 * RESETS the water for its profile instead of raising it: the
 * override is a deliberate, journaled regression, not a
 * rollback. */
int state_journal_behind(const struct rose_state *st, char *err,
				size_t errlen)
{
	FILE *f;
	char line[1024];
	struct {
		uint32_t prof_id;
		uint32_t rev;
		uint64_t epoch;
		/* 2-R1 correction bookkeeping: prev_* is the
		 * water as it stood immediately before the
		 * receipt that set the current water; last_*
		 * is the most recent receipt seen for this
		 * profile in the window, and last_raised
		 * whether that receipt is the one that set
		 * the current water. */
		uint32_t prev_rev;
		uint64_t prev_epoch;
		uint32_t last_rev;
		uint64_t last_epoch;
		int have_last;
		int last_raised;
		int last_rotate;
	} waters[ROSE_STATE_MAX_PROFILES];
	int nwaters = 0;
	uint32_t legacy_max_rev = 0;
	int have_receipt = 0;
	int k;

	if (st->nprof <= 0)
		return 0;
	int fd = open_regular_file(journal_path, O_RDONLY);
	struct stat meta;
	if (fd < 0 && errno == ENOENT)
		return 0;
	if (fd < 0 || fstat(fd, &meta) || meta.st_size > 64 * 1024 * 1024 ||
	    !(f = fdopen(fd, "r"))) {
		if (fd >= 0)
			close(fd);
		snprintf(err, errlen, "cannot verify journal (unreadable, unsafe or above 64 MiB)");
		return 1;
	}
	while (fgets(line, sizeof(line), f)) {
		if (!strchr(line, '\n') || ftello(f) > meta.st_size) {
			fclose(f);
			snprintf(err, errlen, "incomplete, oversized or changing journal entry");
			return 1;
		}
		const char *pp;
		unsigned int pid = 0, prev = 0;
		unsigned long long pepoch = 0;
		int is_override =
			strstr(line, "regression override") != NULL;

		if (strstr(line, "state created by load-attach")) {
			nwaters = 0;
			legacy_max_rev = 0;
			have_receipt = 0;
			continue;
		}
		if (strstr(line, "state save failed after verified")) {
			/* The A55 record: a receipt was journaled
			 * for a verified write whose state save
			 * then failed, so the state file
			 * legitimately did NOT advance to that
			 * write. The journal corrects its own
			 * receipt here; the cross-check reads the
			 * correction, or a single failed save
			 * would leave the journal permanently
			 * ahead of every healable state.
			 *
			 * The correction is precise (2-R1), not
			 * revision-wide. The failure line names
			 * its write (profile_id=, revision=, and
			 * epoch= for rotate); it cancels only
			 * that profile's most recent preceding
			 * receipt, of the same kind, at the same
			 * revision (and epoch, for rotate), and
			 * only when that receipt is the one that
			 * set the profile's current water; the
			 * water then falls back to what it was
			 * immediately before that receipt. Every
			 * other water is untouched: another
			 * profile whose water happens to stand at
			 * the same revision keeps it, and a
			 * rotate failure with no receipt before
			 * it (impossible since the 2-R1 reorder
			 * of cmd_rotate, routine before it)
			 * cancels nothing. The legacy revision
			 * water is never lowered here: the line
			 * names a profile, so it can only cancel
			 * a profiled receipt. */
			const char *pp = strstr(line, "profile_id=");
			unsigned int fpid = 0, frev = 0;
			unsigned long long fepoch = 0;
			int is_rot = strstr(line,
					    "after verified rotate") != NULL;
			int nscan = 0;
			int w;

			if (pp)
				nscan = sscanf(pp,
					       "profile_id=%u revision=%u "
					       "epoch=%llu",
					       &fpid, &frev, &fepoch);
			if (nscan >= 2 && (!is_rot || nscan == 3)) {
				for (w = 0; w < nwaters; w++) {
					if (waters[w].prof_id != fpid ||
					    !waters[w].have_last ||
					    !waters[w].last_raised ||
					    waters[w].last_rotate != is_rot ||
					    waters[w].last_rev != frev ||
					    (is_rot &&
					     waters[w].last_epoch != fepoch))
						continue;
					waters[w].rev = waters[w].prev_rev;
					waters[w].epoch =
						waters[w].prev_epoch;
					waters[w].have_last = 0;
					break;
				}
			}
			continue;
		}
		if (!strstr(line, "receipt apply") &&
		    !strstr(line, "receipt rotate"))
			continue;
		pp = strstr(line, "profile=");
		if (pp && sscanf(pp, "profile=%u revision=%u epoch=%llu",
				 &pid, &prev, &pepoch) == 3) {
			int w;

			have_receipt = 1;
			for (w = 0; w < nwaters; w++)
				if (waters[w].prof_id == pid)
					break;
			if (w == nwaters &&
			    nwaters < ROSE_STATE_MAX_PROFILES) {
				waters[w].prof_id = pid;
				waters[w].rev = 0;
				waters[w].epoch = 0;
				waters[w].prev_rev = 0;
				waters[w].prev_epoch = 0;
				waters[w].last_rev = 0;
				waters[w].last_epoch = 0;
				waters[w].have_last = 0;
				waters[w].last_raised = 0;
				waters[w].last_rotate = 0;
				nwaters++;
			}
			if (w < nwaters) {
				if (is_override || prev > waters[w].rev ||
				    (prev == waters[w].rev &&
				     pepoch > waters[w].epoch)) {
					waters[w].prev_rev = waters[w].rev;
					waters[w].prev_epoch =
						waters[w].epoch;
					waters[w].rev = prev;
					waters[w].epoch = (uint64_t)pepoch;
					waters[w].last_raised = 1;
				} else {
					waters[w].last_raised = 0;
				}
				waters[w].last_rev = prev;
				waters[w].last_epoch = (uint64_t)pepoch;
				waters[w].last_rotate =
					strstr(line, "receipt rotate") != NULL;
				waters[w].have_last = 1;
			}
			continue;
		}
		pp = strstr(line, "revision=");
		if (pp && sscanf(pp, "revision=%u", &prev) == 1) {
			have_receipt = 1;
			if (is_override || prev > legacy_max_rev)
				legacy_max_rev = prev;
		}
	}
	int io_error = ferror(f);
	if (fclose(f) || io_error) {
		snprintf(err, errlen, "journal read failed");
		return 1;
	}
	if (!have_receipt)
		return 0;
	for (k = 0; k < st->nprof; k++) {
		int w;

		for (w = 0; w < nwaters; w++)
			if (waters[w].prof_id == st->prof_id[k])
				break;
		if (w < nwaters &&
		    (st->prof_rev[k] < waters[w].rev ||
		     (st->prof_rev[k] == waters[w].rev &&
		      st->prof_epoch[k] < waters[w].epoch))) {
			snprintf(err, errlen,
				 "the state file is behind the journal "
				 "for profile %u (state revision %u "
				 "epoch %llu; the journal records "
				 "revision %u epoch %llu): the state was "
				 "rolled back or a save was lost",
				 st->prof_id[k], st->prof_rev[k],
				 (unsigned long long)st->prof_epoch[k],
				 waters[w].rev,
				 (unsigned long long)waters[w].epoch);
			return 1;
		}
	}
	if (legacy_max_rev > 0) {
		uint32_t smax = 0;

		for (k = 0; k < st->nprof; k++)
			if (st->prof_rev[k] > smax)
				smax = st->prof_rev[k];
		if (smax < legacy_max_rev) {
			snprintf(err, errlen,
				 "the state file is behind the journal "
				 "(state maximum revision %u; the journal "
				 "records revision %u): the state was "
				 "rolled back or a save was lost",
				 smax, legacy_max_rev);
			return 1;
		}
	}
	return 0;
}

/* the state gate for state-dependent commands. Returns 0
 * when the loaded state may be used; returns 2, with a named
 * and journaled refusal, when it may not. Callers invoke it
 * immediately after state_load, before any state field is
 * trusted. One command does NOT call it, deliberately:
 * emergency-detach (the stop must work on a corrupt state; it
 * verifies identity against the pins instead, A70).
 * epoch-of DOES call it: the epoch it prints feeds
 * the next generation draw, so an unauthenticated epoch 999
 * must refuse here, not propagate into a bundle.
 * cleanup calls the pieces itself: disposal must remain
 * possible for exactly the corrupt residue, so it proceeds on
 * its live-kernel probe and journals the condition instead. */
int state_refuse_untrusted(const char *cmd,
				  const struct rose_state *st)
{
	char err[256];

	if (!st->present)
		return 0;
	if (st->integrity_failed) {
		fprintf(stderr,
			"rose_manager: %s: state file %s failed its "
			"integrity check (%s); refusing (A27). The "
			"file was not modified. Inspect it, restore "
			"the copy held in a cleanup archive, or "
			"remove it and re-attach.\n",
			cmd, state_path, st->integrity_err);
		journal_log("refused %s: state integrity failure (%s) "
			    "(A27)", cmd, st->integrity_err);
		return 2;
	}
	if (state_journal_behind(st, err, sizeof(err))) {
		fprintf(stderr,
			"rose_manager: %s: %s; refusing (A27). "
			"Restore the current state from a cleanup "
			"archive or re-attach.\n", cmd, err);
		journal_log("refused %s: %s (A27)", cmd, err);
		return 2;
	}
	return 0;
}

/* Returns: 0 = bundle may proceed (and state is updated in memory;
 * caller saves after the effect verifies), -1 = refuse. */
int state_check_bundle(struct rose_state *s,
			      const struct rose_bundle *b,
			      int allow_regression, char *err,
			      size_t err_len)
{
	int k;

	for (k = 0; k < s->nprof; k++) {
		if (s->prof_id[k] != b->profile_id)
			continue;
		if (b->profile_revision < s->prof_rev[k] &&
		    !allow_regression) {
			snprintf(err, err_len,
				 "revision regression for profile %u: %u < "
				 "recorded %u (refused; replay/downgrade "
				 "protection, A4). Override with "
				 "--allow-revision-regression if intended.",
				 b->profile_id, b->profile_revision,
				 s->prof_rev[k]);
			return -1;
		}
		/* generation identity is the triple (profile_id,
		 * revision, epoch). The epoch is a state-kept
		 * monotonic counter decoupled from the authoring
		 * revision: a redraw at the SAME revision with a NEW
		 * epoch is the normal rotation path, not a
		 * consistency violation; the epoch may never go
		 * backwards. */
		if (b->profile_epoch < s->prof_epoch[k] &&
		    !allow_regression) {
			snprintf(err, err_len,
				 "epoch regression for profile %u: %llu < "
				 "recorded %llu (refused, A50; the "
				 "rotation counter never goes backwards)",
				 b->profile_id,
				 (unsigned long long)b->profile_epoch,
				 (unsigned long long)s->prof_epoch[k]);
			return -1;
		}
		if (b->profile_revision == s->prof_rev[k] &&
		    b->profile_epoch == s->prof_epoch[k] &&
		    memcmp(s->prof_digest[k], b->profile_digest, 16) != 0) {
			snprintf(err, err_len,
				 "profile %u revision %u epoch %llu "
				 "re-issued with a different digest; "
				 "refusing (digest consistency, A4/A50)",
				 b->profile_id, b->profile_revision,
				 (unsigned long long)b->profile_epoch);
			return -1;
		}
		if (b->profile_revision > s->prof_rev[k] ||
		    b->profile_epoch > s->prof_epoch[k]) {
			s->prof_rev[k] = b->profile_revision;
			s->prof_epoch[k] = b->profile_epoch;
			memcpy(s->prof_digest[k], b->profile_digest, 16);
		}
		return 0;
	}
	if (s->nprof >= ROSE_STATE_MAX_PROFILES) {
		snprintf(err, err_len, "state file profile table full");
		return -1;
	}
	k = s->nprof++;
	s->prof_id[k] = b->profile_id;
	s->prof_rev[k] = b->profile_revision;
	s->prof_epoch[k] = b->profile_epoch;
	memcpy(s->prof_digest[k], b->profile_digest, 16);
	return 0;
}

/* Record how the bundle at a profile's high-water mark arrived
 *. The bundle-writing verbs call this
 * after state_check_bundle has admitted the bundle, so the state
 * entry for its (profile, revision, epoch, digest) triple is
 * the one the presentation just set or matched; the provenance
 * is recorded against exactly that entry and lands with the
 * verb's state_save. mode NULL records "unknown": the record
 * distinguishes "the verb looked and could not authenticate
 * provenance" from "never recorded" (empty), the distinction
 * A3's break erased. */
void state_record_provenance(struct rose_state *s,
				    const struct rose_bundle *b,
				    const char *mode,
				    const char *slice_sha)
{
	int k;

	for (k = 0; k < s->nprof; k++) {
		if (s->prof_id[k] != b->profile_id ||
		    s->prof_rev[k] != b->profile_revision ||
		    s->prof_epoch[k] != b->profile_epoch ||
		    memcmp(s->prof_digest[k], b->profile_digest, 16) != 0)
			continue;
		snprintf(s->prof_prov[k], sizeof(s->prof_prov[k]),
			 "%s", mode ? mode : "unknown");
		if (slice_sha && strlen(slice_sha) == 64)
			snprintf(s->prof_slice[k],
				 sizeof(s->prof_slice[k]), "%s", slice_sha);
		else
			s->prof_slice[k][0] = '\0';
		return;
	}
}

void read_boot_id(char *out, size_t len)
{
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");

	snprintf(out, len, "?");
	if (f) {
		if (fgets(out, (int)len, f))
			out[strcspn(out, "\n")] = '\0';
		fclose(f);
	}
}
