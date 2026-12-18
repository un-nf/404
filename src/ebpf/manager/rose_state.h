#ifndef ROSE_MANAGER_STATE_H
#define ROSE_MANAGER_STATE_H

#include <stddef.h>
#include <stdint.h>

#include "rose_abi.h"

#define ROSE_STATE_MAX_PROFILES 32
struct rose_state {
	int present;
	int integrity_failed;	/* file present but its digest
				 * trailer is missing or mismatched;
				 * the parsed fields are untrusted */
	char integrity_err[128]; /* why, for the named refusals */
	uint32_t prog_id;
	uint8_t prog_tag[8];
	int has_tag;
	char boot_id[64];
	unsigned long netns_ino; /* netns inode of the attach
				  * namespace, recorded at load-attach.
				  * Watch verdicts are namespace-relative;
				  * the artifact names its namespace and
				  * watch refuses a verdict from any
				  * other. 0 = unrecorded (pre-A73 state). */
	char iface[64];
	/* The egress object path given at attach time. Apply needs
	 * it to reconcile the TS pairing: the ingress object
	 * is derived from it, exactly as load-attach derives it.
	 * Empty in state files written before A39. */
	char obj_path[512];
	/* Recorded native initial TTL / hop limit (traceroute
	 * reconciliation, R2): measured or declared at load-attach,
	 * -1 when unrecorded. A measured host fact: never rotated,
	 * never part of any bundle or digest. Consumed by the
	 * kernel membership test through the per-attach config
	 * map, and by the watch drift comparison. */
	int native_v4;
	int native_v6;
	uint32_t prof_id[ROSE_STATE_MAX_PROFILES];
	uint32_t prof_rev[ROSE_STATE_MAX_PROFILES];
	uint64_t prof_epoch[ROSE_STATE_MAX_PROFILES];
	uint8_t prof_digest[ROSE_STATE_MAX_PROFILES][16];
	/* Joint-wiring provenance (fix batch; adversary A3): how
	 * the bundle at each profile's high-water mark arrived, as
	 * recorded from the bundle's authenticated settings file
	 * when a bundle-writing verb admitted it:
	 * "derived-from-secret", "explicit-slice", or "unknown"
	 * (the verb looked and could not authenticate provenance).
	 * Empty = never recorded (a state written before this
	 * record existed, or by a path that does not record). The
	 * distinction matters: A3's break was that the record
	 * could not represent provenance at all, so a bundle whose
	 * values arrived as data in a slice file was journaled,
	 * statused, and watched exactly as one the identity secret
	 * drew. */
	char prof_prov[ROSE_STATE_MAX_PROFILES][24];
	char prof_slice[ROSE_STATE_MAX_PROFILES][65];
	int nprof;
};

extern const char *journal_path;
extern char state_path[1024];
extern char latch_path[1024];
extern char lock_path[1024];
extern char marker_path[1024];
extern char devices_path[1024];
extern char vpn_path[1024];
extern char vpn_state_tmp_path[1024];
extern char vpn_key_path[1024];
extern char vpn_resolv_bak_path[1024];
extern char vpn_provider_path[1024];
extern char vpn_tz_bak_path[1024];
extern char vpn_timezone_bak_path[1024];
int apply_state_dir(const char *dir, int journal_given);
int journal_log(const char *fmt, ...);
int latch_is_set(void);
int latch_set(const char *why);
int latch_check(const char *cmd);
int manager_lock(void);
int state_load(struct rose_state *s);
int state_save(const struct rose_state *s);
int state_refuse_untrusted(const char *cmd,
				  const struct rose_state *st);
int state_journal_behind(const struct rose_state *st, char *err, size_t errlen);
int state_check_bundle(struct rose_state *s,
			      const struct rose_bundle *b,
			      int allow_regression, char *err,
			      size_t err_len);
void state_record_provenance(struct rose_state *s,
				    const struct rose_bundle *b,
				    const char *mode,
				    const char *slice_sha);
void read_boot_id(char *out, size_t len);

#endif
