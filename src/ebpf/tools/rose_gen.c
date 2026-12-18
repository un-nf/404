/* Compile a profile into a Rose bundle, host settings, and expected SYN
 * signatures. Validate that the packet and host settings agree before
 * writing output. Sampling selects a whole SYN shape before applying
 * explicit overrides. The bundle and settings share a content digest.
 */
#include <fcntl.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "rose_abi.h"
#include "sha256.h"
#include "json_min.h"
#include "../rose_canonical.h"

#define GEN_EXIT_DIVERGENCE 2
#define GEN_EXIT_INVALID 3

/* ------------------------------------------------------------------ */
/* Effective profile: the single internal representation both output  */
/* derivations read.                                                  */
/* ------------------------------------------------------------------ */

#define OPT_MSS 1
#define OPT_SACK 2
#define OPT_TS 3
#define OPT_NOP 4
#define OPT_WS 5

struct eff_profile {
	uint32_t profile_id;
	uint32_t revision;
	char name[128];
	/* wire section */
	int has_ttl;
	uint8_t ttl_v4;
	uint8_t hop_limit_v6;
	int has_window;
	uint16_t window;
	int has_template;
	uint16_t mss_v4;
	uint16_t mss_v6;
	uint8_t wscale;
	int opts[16];
	int n_opts;
	/* policies */
	int df_ipid_zero;	/* 0 keep, 1 df-set + ipid-zero (atomic) */
	int ts_offset_policy;	/* 0 keep, 1 offset */
	int32_t ts_offset;
	int ts_offset_explicit;	/* policies.ts_offset was present */
	/* Identity-seeded generation: in identity
	 * mode the sampler seed is derived from the someguy identity
	 * secret, never from the profile; a per-profile constant seed
	 * is test-fixture mode only. */
	int identity_mode;
	int sample_seed_present;
	long sample_seed;
	int identity_ts_drawn;
	uint64_t identity_epoch;
	/* stack section */
	long st_timestamps;
	long st_window_scaling;
	long st_sack;
	long st_ecn;
	long st_default_ttl;	/* 0 = unset */
	long st_rwnd_init;	/* 0 = unset (defaults to window) */
	long st_window_clamp;	/* 0 = unset */
	long st_advmss_v4;	/* 0 = unset */
	long st_advmss_v6;	/* 0 = unset */
	/* sampling provenance */
	char sampled_shape[160]; /* drawn shape identity, "" if none */
	int sampled;		/* a population draw fed this profile */
	/* Joint-wiring provenance (fix batch): the SHA-256 of the
	 * profile file as read, and the derivation mode it implies
	 * (see the header note). */
	char slice_sha256[65];
};

static int opt_from_name(const char *s)
{
	if (strcmp(s, "mss") == 0) return OPT_MSS;
	if (strcmp(s, "sack") == 0) return OPT_SACK;
	if (strcmp(s, "ts") == 0) return OPT_TS;
	if (strcmp(s, "nop") == 0) return OPT_NOP;
	if (strcmp(s, "ws") == 0) return OPT_WS;
	return -1;
}

static const char *opt_name(int o)
{
	switch (o) {
	case OPT_MSS: return "mss";
	case OPT_SACK: return "sack";
	case OPT_TS: return "ts";
	case OPT_NOP: return "nop";
	case OPT_WS: return "ws";
	}
	return "?";
}

static int opts_contain(const struct eff_profile *p, int opt)
{
	int i;

	for (i = 0; i < p->n_opts; i++)
		if (p->opts[i] == opt)
			return 1;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Population sampling: whole shapes, weighted by observed count.     */
/* ------------------------------------------------------------------ */

static uint64_t rng_state;

static uint64_t rng_next(void)
{
	uint64_t x = rng_state;

	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	rng_state = x;
	return x * 0x2545F4914F6CDD1DULL;
}

struct shape {
	long window;
	long mss_v4;
	long wscale;
	long count;
	int opts[16];
	int n_opts;
	char ja4t[160];	/* shape identity label: the entry's "id",
			 * or its "ja4t" on files that carry that
			 * instead (log/diagnostic use only) */
};

/* Find population by name; draw one shape weighted by count.
 * Returns 0 on success, -1 with err set otherwise. */
static int sample_shape(const struct jm_node *popdoc, const char *popname,
			uint64_t seed, struct shape *out, char *err,
			size_t err_len)
{
	const struct jm_node *pops = jm_get(popdoc, "populations");
	const struct jm_node *pop = NULL;
	size_t i;
	uint64_t total = 0, draw;
	const struct jm_node *shapes;

	if (!pops || pops->type != JM_ARR) {
		snprintf(err, err_len, "populations file has no "
			 "\"populations\" array");
		return -1;
	}
	for (i = 0; i < pops->count; i++) {
		const char *nm = NULL;

		if (jm_str(pops->items[i], "name", &nm) == 0 &&
		    strcmp(nm, popname) == 0) {
			pop = pops->items[i];
			break;
		}
	}
	if (!pop) {
		snprintf(err, err_len, "population \"%s\" not found", popname);
		return -1;
	}
	shapes = jm_get(pop, "shapes");
	if (!shapes || shapes->type != JM_ARR || shapes->count == 0) {
		snprintf(err, err_len, "population \"%s\" has no shapes",
			 popname);
		return -1;
	}
	for (i = 0; i < shapes->count; i++) {
		long c = 0;

		jm_int(shapes->items[i], "count", &c);
		if (c > 0)
			total += (uint64_t)c;
	}
	if (total == 0) {
		snprintf(err, err_len, "population \"%s\" shapes have no "
			 "positive counts", popname);
		return -1;
	}
	rng_state = seed ? seed : 0x9E3779B97F4A7C15ULL;
	draw = rng_next() % total;
	for (i = 0; i < shapes->count; i++) {
		const struct jm_node *s = shapes->items[i];
		const struct jm_node *oarr;
		long c = 0;
		size_t j;

		jm_int(s, "count", &c);
		if (c <= 0)
			continue;
		if (draw >= (uint64_t)c) {
			draw -= (uint64_t)c;
			continue;
		}
		/* This shape. */
		memset(out, 0, sizeof(*out));
		jm_int(s, "window", &out->window);
		jm_int(s, "mss_v4", &out->mss_v4);
		jm_int(s, "wscale", &out->wscale);
		out->count = c;
		{
			const char *j = NULL;

			/* Shape identity: prefer the entry's "id"
			 * (the licensed populations file; JA4T
			 * strings are not carried in shipped data,
			 * V-LIC-2). Fall back to "ja4t" for research
			 * files that still use it. */
			if (jm_str(s, "id", &j) != 0)
				jm_str(s, "ja4t", &j);
			if (j)
				snprintf(out->ja4t, sizeof(out->ja4t),
					 "%s", j);
		}
		oarr = jm_get(s, "options");
		if (!oarr || oarr->type != JM_ARR) {
			snprintf(err, err_len, "shape %zu has no options "
				 "array", i);
			return -1;
		}
		for (j = 0; j < oarr->count && j < 16; j++) {
			int o;

			if (oarr->items[j]->type != JM_STR) {
				snprintf(err, err_len, "shape %zu option "
					 "%zu not a string", i, j);
				return -1;
			}
			o = opt_from_name(oarr->items[j]->str);
			if (o < 0) {
				snprintf(err, err_len, "shape %zu has "
					 "unknown option \"%s\"", i,
					 oarr->items[j]->str);
				return -1;
			}
			out->opts[out->n_opts++] = o;
		}
		return 0;
	}
	snprintf(err, err_len, "sampling fell through (count drift)");
	return -1;
}

/* ------------------------------------------------------------------ */
/* Profile loading                                                    */
/* ------------------------------------------------------------------ */

static char *read_all(const char *path)
{
	FILE *f = fopen(path, "rb");
	char *buf;
	long len;

	if (!f)
		return NULL;
	fseek(f, 0, SEEK_END);
	len = ftell(f);
	fseek(f, 0, SEEK_SET);
	if (len < 0 || len > 1024 * 1024) {
		fclose(f);
		return NULL;
	}
	buf = malloc((size_t)len + 1);
	if (!buf) {
		fclose(f);
		return NULL;
	}
	if (len > 0 && fread(buf, 1, (size_t)len, f) != (size_t)len) {
		free(buf);
		fclose(f);
		return NULL;
	}
	buf[len] = '\0';
	fclose(f);
	return buf;
}

/* SHA-256 of a file's bytes as read_all returns them (the exact
 * bytes the JSON parser consumes), as lowercase hex. Used for the
 * slice pin and the provenance record: one definition, so the
 * pinned hash and the recorded hash are the same hash. */
static int hash_file_hex(const char *path, char hex[65])
{
	static const char hexd[] = "0123456789abcdef";
	char *text = read_all(path);
	uint8_t dig[32];
	int i;

	if (!text)
		return -1;
	rose_sha256((const uint8_t *)text, strlen(text), dig);
	free(text);
	for (i = 0; i < 32; i++) {
		hex[2 * i] = hexd[dig[i] >> 4];
		hex[2 * i + 1] = hexd[dig[i] & 15];
	}
	hex[64] = '\0';
	return 0;
}

/* The derivation mode the settings meta records (joint-wiring
 * fix batch): the wire shape is the identity secret's own draw
 * only when identity mode sampled a population with the derived
 * seed. Every other path (an authored profile, the generator
 * slice, a constant-seed fixture draw) delivered its values as
 * data in a file. */
static const char *derivation_mode_of(const struct eff_profile *p)
{
	return (p->identity_mode && p->sampled) ? "derived-from-secret"
					       : "explicit-slice";
}

/* every JSON long that lands in a narrower field is range-checked
 * BEFORE the cast, at the assignment site in load_profile. The later
 * check_ranges() reads the stored values and cannot see a wrap:
 * tcp.window 70000 stored into a uint16_t is 4464 and passed every
 * check, wscale 263 became 7, ttl 320 became 64 (while 511 wrapped
 * to 255 and was refused for the wrong reason). This is A20's defect
 * class (mk_bundle truncating) inside the generator. The macro is
 * only valid inside load_profile, whose fail path it uses. */
#define WIDTH(field, v, lo, hi) do { \
	if ((v) < (lo) || (v) > (hi)) { \
		snprintf(err, err_len, "%s %ld out of width [%ld..%ld]: " \
			 "refused before cast (A37)", field, (long)(v), \
			 (long)(lo), (long)(hi)); \
		goto fail; \
	} } while (0)

/* Identity-seed derivation (A38, adopted in the A15 analysis):
 * the production sampler seed is derived from the someguy
 * identity secret with the profile id and rotation epoch as
 * domain-separated context:
 *   seed = first 8 bytes (big-endian) of
 *          SHA-256(secret || "rose-seed-v1" || be32(profile_id)
 *                  || be64(epoch))
 * The seed rotates with the identity and with the epoch; nothing
 * about it is per-profile constant. Set from main's options.
 *
 * Gateway form (GW-1, design note section 5): with --device-mac,
 * the derivation is domain-separated and keyed per device:
 *   seed = first 8 bytes (big-endian) of
 *          SHA-256(secret || "rose-gw-seed-v1" || mac[6]
 *                  || be32(profile_id) || be64(device_epoch))
 * The secret is the gateway's per-install identity secret, held to
 * the same A54 hygiene by the same loader below. A device's bundle
 * is thereby a deterministic function of (install secret, device,
 * profile, epoch), and nothing one device emits can derive another
 * device's bundle. The host derivation is byte-identical to before:
 * the domain string and the MAC enter only in device mode. */
static const char *gen_identity_secret_path;
static int gen_epoch_set;
static uint64_t gen_epoch;
/* GW-1: --device-mac switches derive_identity_seed to the gateway
 * domain above. gen_device_mac is the 6 raw bytes. */
static int gen_device_mac_set;
static uint8_t gen_device_mac[6];

static int derive_identity_seed(const char *path, uint32_t profile_id,
				uint64_t epoch, uint64_t *out,
				char *err, size_t err_len)
{
	FILE *f;
	int fd;
	uint8_t *secret;
	long len;
	struct stat sb;
	struct rose_sha256_ctx ctx;
	uint8_t digest[32];
	uint8_t be[8];
	int i;

	/* the identity secret is key material and is held to
	 * a key file's hygiene. Permissions broader than 0600 are
	 * refused outright: a world-readable secret is a shared
	 * secret, and a shared secret makes every installation's
	 * draws identical, which is the fingerprint this design
	 * exists to avoid. */
	fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0 || fstat(fd, &sb) != 0 || !S_ISREG(sb.st_mode)) {
		if (fd >= 0)
			close(fd);
		snprintf(err, err_len, "expected regular identity secret %s", path);
		return -1;
	}
	if (sb.st_mode & 0077) {
		close(fd);
		snprintf(err, err_len, "identity secret %s has mode "
			 "%03o, broader than 0600 (A54: the identity "
			 "secret must not be group- or world-readable)",
			 path, sb.st_mode & 0777);
		return -1;
	}
	if (sb.st_size <= 0 || sb.st_size > 1024 * 1024) {
		close(fd);
		snprintf(err, err_len, "identity secret %s has unusable "
			 "length (A54: maximum 1 MiB)", path);
		return -1;
	}
	len = (long)sb.st_size;
	f = fdopen(fd, "rb");
	if (!f) {
		close(fd);
		snprintf(err, err_len, "cannot read identity secret %s", path);
		return -1;
	}
	secret = malloc((size_t)len);
	if (!secret) {
		fclose(f);
		snprintf(err, err_len, "out of memory reading identity "
			 "secret");
		return -1;
	}
	if (fread(secret, 1, (size_t)len, f) != (size_t)len ||
	    fgetc(f) != EOF || ferror(f)) {
		free(secret);
		fclose(f);
		snprintf(err, err_len, "inconsistent read on identity secret %s",
			 path);
		return -1;
	}
	fclose(f);
	/* The distro writes exactly 32 random bytes. At this width even
	 * LF and CRLF are key material. Preserve the legacy single
	 * terminator rule for longer files and every prior valid key. */
	if (len > 32 && secret[len - 1] == '\n')
		len -= secret[len - 2] == '\r' ? 2 : 1;
	if (len < 32) {
		free(secret);
		snprintf(err, err_len, "identity secret %s is %ld "
			 "bytes of key material; at "
			 "least 32 required (A54)", path, len);
		return -1;
	}
	rose_sha256_init(&ctx);
	rose_sha256_update(&ctx, secret, (size_t)len);
	free(secret);
	if (gen_device_mac_set) {
		rose_sha256_update(&ctx,
				   (const uint8_t *)"rose-gw-seed-v1",
				   strlen("rose-gw-seed-v1"));
		rose_sha256_update(&ctx, gen_device_mac, 6);
	} else {
		rose_sha256_update(&ctx, (const uint8_t *)"rose-seed-v1",
				   strlen("rose-seed-v1"));
	}
	be[0] = (uint8_t)(profile_id >> 24);
	be[1] = (uint8_t)(profile_id >> 16);
	be[2] = (uint8_t)(profile_id >> 8);
	be[3] = (uint8_t)profile_id;
	rose_sha256_update(&ctx, be, 4);
	for (i = 0; i < 8; i++)
		be[i] = (uint8_t)(epoch >> (56 - i * 8));
	rose_sha256_update(&ctx, be, 8);
	rose_sha256_final(&ctx, digest);
	*out = 0;
	for (i = 0; i < 8; i++)
		*out = (*out << 8) | digest[i];
	return 0;
}

static int load_profile(const char *path, struct eff_profile *p,
			const struct jm_node **popdoc_out,
			const char *pop_path, char *err, size_t err_len)
{
	char *text = read_all(path);
	const char *jerr = NULL;
	struct jm_node *doc;
	const struct jm_node *tcp, *net, *stack, *pol;
	long v;
	uint64_t identity_seed = 0;
	int sampled = 0;

	if (!text) {
		snprintf(err, err_len, "cannot read profile %s", path);
		return -1;
	}
	doc = jm_parse(text, &jerr);
	free(text);
	if (!doc) {
		snprintf(err, err_len, "profile JSON: %s", jerr);
		return -1;
	}
	memset(p, 0, sizeof(*p));
	*popdoc_out = NULL;
	/* Provenance: the profile file's own hash, recorded in the
	 * settings meta and checked against --expect-slice-sha256
	 * in main. A read failure here is not fatal to generation;
	 * the pin check in main is the fatal path, and it runs
	 * before load_profile is called. */
	if (hash_file_hex(path, p->slice_sha256) != 0)
		p->slice_sha256[0] = '\0';

	if (jm_int(doc, "profile_id", &v) != 0) {
		snprintf(err, err_len, "profile_id missing");
		goto fail;
	}
	WIDTH("profile_id", v, 1, 4294967295L);
	p->profile_id = (uint32_t)v;
	if (jm_int(doc, "revision", &v) != 0) {
		snprintf(err, err_len, "revision missing");
		goto fail;
	}
	WIDTH("revision", v, 1, 4294967295L);
	p->revision = (uint32_t)v;
	if (gen_identity_secret_path) {
		p->identity_mode = 1;
		p->identity_epoch = gen_epoch_set ? gen_epoch
						   : p->revision;
		if (derive_identity_seed(gen_identity_secret_path,
					 p->profile_id,
					 p->identity_epoch,
					 &identity_seed,
					 err, err_len) != 0)
			goto fail;
	}
	{
		const char *nm = "";

		jm_str(doc, "name", &nm);
		snprintf(p->name, sizeof(p->name), "%s", nm);
	}

	net = jm_get(doc, "network");
	tcp = jm_get(doc, "tcp");
	stack = jm_get(doc, "stack");
	pol = jm_get(doc, "policies");
	if (!tcp) {
		snprintf(err, err_len, "profile has no \"tcp\" section");
		goto fail;
	}

	/* Optional population sampling first: sampled fields are the
	 * base, explicit fields override. */
	{
		const struct jm_node *sample = jm_get(doc, "sample");

		if (sample) {
			const char *popname = NULL;
			long seed = 0;
			char *poptext;
			const char *perr = NULL;
			struct jm_node *popdoc;
			struct shape sh;

			if (!pop_path) {
				snprintf(err, err_len, "profile samples a "
					 "population but no --populations "
					 "file was given");
				goto fail;
			}
			if (jm_str(sample, "population", &popname) != 0) {
				snprintf(err, err_len, "sample.population "
					 "missing");
				goto fail;
			}
			p->sample_seed_present =
				jm_int(sample, "seed", &seed) == 0;
			p->sample_seed = seed;
			if (!p->identity_mode && seed < 0) {
				snprintf(err, err_len, "sample.seed %ld "
					 "negative: refused (A37)", seed);
				goto fail;
			}
			poptext = read_all(pop_path);
			if (!poptext) {
				snprintf(err, err_len, "cannot read "
					 "populations %s", pop_path);
				goto fail;
			}
			popdoc = jm_parse(poptext, &perr);
			free(poptext);
			if (!popdoc) {
				snprintf(err, err_len, "populations JSON: "
					 "%s", perr);
				goto fail;
			}
			*popdoc_out = popdoc;
			if (sample_shape(popdoc, popname,
					 p->identity_mode ? identity_seed
							  : (uint64_t)seed,
					 &sh, err, err_len) != 0)
				goto fail;
			sampled = 1;
			/* The populations file is input too: its
			 * shape values get the same width rule
			 * before they are cast into wire fields. */
			if (sh.window < 0 || sh.window > 65535 ||
			    sh.mss_v4 < 0 || sh.mss_v4 > 65535 ||
			    sh.wscale < 0 || sh.wscale > 255) {
				snprintf(err, err_len, "sampled shape "
					 "out of width (window %ld, "
					 "mss_v4 %ld, wscale %ld): "
					 "refused before cast (A37)",
					 sh.window, sh.mss_v4, sh.wscale);
				goto fail;
			}
			p->has_window = 1;
			p->window = (uint16_t)sh.window;
			p->has_template = 1;
			p->mss_v4 = (uint16_t)sh.mss_v4;
			p->wscale = (uint8_t)sh.wscale;
			memcpy(p->opts, sh.opts,
			       sizeof(int) * (size_t)sh.n_opts);
			p->n_opts = sh.n_opts;
			snprintf(p->sampled_shape, sizeof(p->sampled_shape),
				 "%s", sh.ja4t);
		}
	}

	/* Wire section. */
	if (net) {
		if (jm_int(net, "ttl_v4", &v) == 0) {
			WIDTH("network.ttl_v4", v, 0, 255);
			p->has_ttl = 1;
			p->ttl_v4 = (uint8_t)v;
			p->hop_limit_v6 = (uint8_t)v;
		}
		if (jm_int(net, "hop_limit_v6", &v) == 0) {
			WIDTH("network.hop_limit_v6", v, 0, 255);
			p->has_ttl = 1;
			p->hop_limit_v6 = (uint8_t)v;
		}
	}
	if (jm_int(tcp, "window", &v) == 0) {
		WIDTH("tcp.window", v, 0, 65535);
		p->has_window = 1;
		p->window = (uint16_t)v;
	}
	if (jm_int(tcp, "mss_v4", &v) == 0) {
		WIDTH("tcp.mss_v4", v, 0, 65535);
		p->mss_v4 = (uint16_t)v;
	}
	if (jm_int(tcp, "mss_v6", &v) == 0) {
		WIDTH("tcp.mss_v6", v, 0, 65535);
		p->mss_v6 = (uint16_t)v;
	}
	if (jm_int(tcp, "wscale", &v) == 0) {
		WIDTH("tcp.wscale", v, 0, 255);
		p->wscale = (uint8_t)v;
	}
	{
		const struct jm_node *oarr = jm_get(tcp, "options");
		size_t j;

		if (oarr) {
			if (oarr->type != JM_ARR) {
				snprintf(err, err_len, "tcp.options is not "
					 "an array");
				goto fail;
			}
			p->has_template = 1;
			p->n_opts = 0;
			for (j = 0; j < oarr->count; j++) {
				int o;

				if (oarr->items[j]->type != JM_STR ||
				    p->n_opts >= 16) {
					snprintf(err, err_len,
						 "tcp.options[%zu] bad", j);
					goto fail;
				}
				o = opt_from_name(oarr->items[j]->str);
				if (o < 0) {
					snprintf(err, err_len,
						 "unknown tcp option \"%s\"",
						 oarr->items[j]->str);
					goto fail;
				}
				p->opts[p->n_opts++] = o;
			}
		}
	}
	if (p->has_template && p->mss_v6 == 0 && p->mss_v4 != 0)
		p->mss_v6 = p->mss_v4 > 20 ? p->mss_v4 - 20 : p->mss_v4;

	/* Policies. df_ipid is ONE enum on purpose: the pair is atomic
	 * because a half-state is unrepresentable here, in the bundle
	 * (the manager requires the two policy fields to agree), and in
	 * the kernel (one branch handles both fields). */
	if (pol) {
		const char *s = NULL;

		if (jm_str(pol, "df_ipid", &s) == 0) {
			if (strcmp(s, "keep") == 0)
				p->df_ipid_zero = 0;
			else if (strcmp(s, "df_set_ipid_zero") == 0)
				p->df_ipid_zero = 1;
			else {
				snprintf(err, err_len, "policies.df_ipid "
					 "\"%s\" unknown (keep | "
					 "df_set_ipid_zero)", s);
				goto fail;
			}
		}
		s = NULL;
		if (jm_str(pol, "ts", &s) == 0) {
			if (strcmp(s, "keep") == 0)
				p->ts_offset_policy = 0;
			else if (strcmp(s, "offset") == 0)
				p->ts_offset_policy = 1;
			else {
				snprintf(err, err_len, "policies.ts \"%s\" "
					 "unknown (keep | offset)", s);
				goto fail;
			}
		}
		if (jm_int(pol, "ts_offset", &v) == 0) {
			WIDTH("policies.ts_offset", v,
			      -2147483647L - 1, 2147483647L);
			p->ts_offset = (int32_t)v;
			p->ts_offset_explicit = 1;
		}
	}

	/* in identity mode an OFFSET profile with NO
	 * explicit ts_offset draws its offset from the SAME seeded
	 * stream as the shape draw, so the offset is per-user,
	 * per-rotation, and never a per-profile constant (the
	 * fixture value 700,000,000 is retired as a production
	 * candidate). The draw is uniform over 0..2^31-1 ticks
	 * (about 24.8 days at 1 kHz); zero is remapped to 1 because
	 * offset 0 is the keep policy. An explicit ts_offset in the
	 * profile always wins: that is fixture mode. */
	if (p->identity_mode && p->ts_offset_policy == 1 &&
	    !p->ts_offset_explicit) {
		uint64_t draw;
		int64_t off;

		if (!sampled)
			rng_state = identity_seed ? identity_seed
				: 0x9E3779B97F4A7C15ULL;
		draw = rng_next();
		off = (int64_t)(draw & 0x7FFFFFFFULL);
		p->ts_offset = (int32_t)(off ? off : 1);
		p->identity_ts_drawn = 1;
	}

	/* Stack section. Defaults mirror a stock Linux stack so an
	 * omitted field means "the stack already does this". */
	p->st_timestamps = 1;
	p->st_window_scaling = 1;
	p->st_sack = 1;
	p->st_ecn = 0;
	if (stack) {
		if (jm_int(stack, "timestamps", &v) == 0)
			p->st_timestamps = v;
		if (jm_int(stack, "window_scaling", &v) == 0)
			p->st_window_scaling = v;
		if (jm_int(stack, "sack", &v) == 0)
			p->st_sack = v;
		if (jm_int(stack, "ecn", &v) == 0)
			p->st_ecn = v;
		if (jm_int(stack, "default_ttl", &v) == 0)
			p->st_default_ttl = v;
		if (jm_int(stack, "rwnd_init", &v) == 0)
			p->st_rwnd_init = v;
		if (jm_int(stack, "window_clamp", &v) == 0)
			p->st_window_clamp = v;
		if (jm_int(stack, "route_advmss_v4", &v) == 0)
			p->st_advmss_v4 = v;
		if (jm_int(stack, "route_advmss_v6", &v) == 0)
			p->st_advmss_v6 = v;
	}
	p->sampled = sampled;
	jm_free(doc);
	return 0;
fail:
	jm_free(doc);
	return -1;
}

/* ------------------------------------------------------------------ */
/* Coherence: generation-not-divergence.                              */
/* ------------------------------------------------------------------ */

static int check_coherence(const struct eff_profile *p, char *err,
			   size_t err_len)
{
#define DIVERGE(...) do { snprintf(err, err_len, __VA_ARGS__); \
			  return GEN_EXIT_DIVERGENCE; } while (0)

	if (p->has_window && p->st_rwnd_init != 0 &&
	    p->st_rwnd_init != p->window)
		DIVERGE("stack.rwnd_init %ld != tcp.window %u: the SYN "
			"would advertise a window the stack does not use "
			"as its initial receive window",
			p->st_rwnd_init, p->window);
	if (p->has_template) {
		if (opts_contain(p, OPT_WS) && !p->st_window_scaling)
			DIVERGE("template offers window scaling but "
				"stack.window_scaling is 0: the stack "
				"would not scale the windows the SYN "
				"negotiates");
		if (p->st_window_scaling && !opts_contain(p, OPT_WS))
			DIVERGE("stack.window_scaling is 1 but the "
				"template has no ws option: the template "
				"would strip scaling the stack negotiated");
		if (opts_contain(p, OPT_TS) && !p->st_timestamps)
			DIVERGE("template offers timestamps but "
				"stack.timestamps is 0");
		if (p->st_timestamps && !opts_contain(p, OPT_TS))
			DIVERGE("stack.timestamps is 1 but the template "
				"has no ts option: the template would "
				"strip timestamps the stack offered");
		if (opts_contain(p, OPT_SACK) && !p->st_sack)
			DIVERGE("template offers SACK but stack.sack "
				"is 0");
		if (p->st_sack && !opts_contain(p, OPT_SACK))
			DIVERGE("stack.sack is 1 but the template has "
				"no sack option: the template would "
				"strip SACK the stack offered");
	}
	if (p->st_advmss_v4 != 0 && p->has_template &&
	    p->st_advmss_v4 != p->mss_v4)
		DIVERGE("stack.route_advmss_v4 %ld != tcp.mss_v4 %u: "
			"the route clamp must match the advertised MSS "
			"or the clamp is cosmetic",
			p->st_advmss_v4, p->mss_v4);
	if (p->st_advmss_v6 != 0 && p->has_template &&
	    p->st_advmss_v6 != p->mss_v6)
		DIVERGE("stack.route_advmss_v6 %ld != tcp.mss_v6 %u",
			p->st_advmss_v6, p->mss_v6);
	if (p->st_default_ttl != 0 && p->has_ttl &&
	    p->st_default_ttl != p->ttl_v4)
		DIVERGE("stack.default_ttl %ld != network.ttl_v4 %u: "
			"packets the rewriter passes would leave with a "
			"different TTL than rewritten ones",
			p->st_default_ttl, p->ttl_v4);
	if (p->ts_offset_policy == 1) {
		if (!opts_contain(p, OPT_TS))
			DIVERGE("policies.ts is \"offset\" but the "
				"template has no ts option to offset");
		if (p->ts_offset == 0)
			DIVERGE("policies.ts is \"offset\" but "
				"policies.ts_offset is 0 (no offset is "
				"the keep policy, say so)");
	}
	return 0;
#undef DIVERGE
}

/* the stock initial TTL / hop-limit values real stacks
 * ship. Anything else (47, 99, 117) is a value a packet
 * ARRIVES with after hops, never a value an ordinary stack is
 * born with. */
static int ttl_is_stock_initial(unsigned int v)
{
	return v == 32 || v == 60 || v == 64 || v == 128;
}

static int check_ranges(const struct eff_profile *p, char *err,
			size_t err_len)
{
#define BAD(...) do { snprintf(err, err_len, __VA_ARGS__); \
		      return GEN_EXIT_INVALID; } while (0)
	if (p->has_ttl) {
		/* The 0b floor, same as the manager's: 255 is an
		 * infrastructure value, refused, not warned. */
		if (p->ttl_v4 == 0 || p->ttl_v4 == 255)
			BAD("ttl_v4 %u refused (0 invalid, 255 "
			    "infrastructure)", p->ttl_v4);
		if (p->hop_limit_v6 == 0 || p->hop_limit_v6 == 255)
			BAD("hop_limit_v6 %u refused (0 invalid, 255 "
			    "is ND)", p->hop_limit_v6);
		/* provenance. The sampler cannot emit a
		 * mid-path TTL (the population file carries no
		 * TTL field at all: JA4T encodes none, so the
		 * guarantee there is structural), which leaves
		 * the authored profile as the only path by
		 * which a non-initial value could reach a
		 * bundle. Refuse it here: stamping a mid-path
		 * value would manufacture the exact signal the
		 * population discipline exists to avoid. */
		if (!ttl_is_stock_initial(p->ttl_v4))
			BAD("ttl_v4 %u refused (not a stock initial "
			    "TTL: 32, 60, 64, 128; A64)", p->ttl_v4);
		if (!ttl_is_stock_initial(p->hop_limit_v6))
			BAD("hop_limit_v6 %u refused (not a stock "
			    "initial hop limit: 32, 60, 64, 128; "
			    "A64)", p->hop_limit_v6);
	}
	if (p->has_window && p->window == 0)
		BAD("tcp.window 0 refused");
	if (p->wscale > 14)
		BAD("wscale %u > 14", p->wscale);
	if (p->has_template) {
		if (p->mss_v4 < 1 || p->mss_v4 > 1460)
			BAD("mss_v4 %u out of range 1..1460", p->mss_v4);
		if (p->mss_v6 < 1 || p->mss_v6 > 1460)
			BAD("mss_v6 %u out of range 1..1460", p->mss_v6);
		if (p->n_opts == 0)
			BAD("tcp.options is empty");
	}
	/* Stack-section longs are stored untruncated, but they are
	 * emitted into settings the applier writes to sysctls and
	 * sockopts: an out-of-width value there is the same defect
	 * one layer down, so the widths are checked here too. */
	if (p->st_default_ttl < 0 || p->st_default_ttl > 255)
		BAD("stack.default_ttl %ld out of range 0..255",
		    p->st_default_ttl);
	/* A64, settings side: a declared stack default is the value
	 * coherence will stamp as the host initial; the same
	 * provenance rule applies (0 means unset: derived). */
	if (p->st_default_ttl != 0 &&
	    !ttl_is_stock_initial((unsigned int)p->st_default_ttl))
		BAD("stack.default_ttl %ld refused (not a stock "
		    "initial TTL: 32, 60, 64, 128; A64)",
		    p->st_default_ttl);
	if (p->st_rwnd_init < 0 || p->st_rwnd_init > 2147483647L)
		BAD("stack.rwnd_init %ld out of range", p->st_rwnd_init);
	if (p->st_window_clamp < 0 || p->st_window_clamp > 2147483647L)
		BAD("stack.window_clamp %ld out of range",
		    p->st_window_clamp);
	if (p->st_advmss_v4 < 0 || p->st_advmss_v4 > 65535)
		BAD("stack.route_advmss_v4 %ld out of range 0..65535",
		    p->st_advmss_v4);
	if (p->st_advmss_v6 < 0 || p->st_advmss_v6 > 65535)
		BAD("stack.route_advmss_v6 %ld out of range 0..65535",
		    p->st_advmss_v6);
	if (p->st_ecn < 0 || p->st_ecn > 2)
		BAD("stack.ecn %ld out of range 0..2", p->st_ecn);
	if (p->st_timestamps < 0 || p->st_timestamps > 1 ||
	    p->st_window_scaling < 0 || p->st_window_scaling > 1 ||
	    p->st_sack < 0 || p->st_sack > 1)
		BAD("stack feature flags must be 0 or 1");
	return 0;
#undef BAD
}

/* ------------------------------------------------------------------ */
/* Template construction                                              */
/* ------------------------------------------------------------------ */

static int build_template(const struct eff_profile *p,
			  struct rose_bundle *b, char *err, size_t err_len)
{
	uint8_t *t = b->opt_template;
	int len = 0, i;

	b->mss_off = ROSE_OFF_NONE;
	b->ws_off = ROSE_OFF_NONE;
	b->ts_off = ROSE_OFF_NONE;
	for (i = 0; i < p->n_opts; i++) {
		switch (p->opts[i]) {
		case OPT_MSS:
			if (len + 4 > ROSE_OPT_TEMPLATE_MAX) goto toolong;
			b->mss_off = (uint8_t)len;
			t[len] = 2; t[len + 1] = 4;
			t[len + 2] = (uint8_t)(p->mss_v4 >> 8);
			t[len + 3] = (uint8_t)(p->mss_v4 & 0xff);
			len += 4;
			break;
		case OPT_SACK:
			if (len + 2 > ROSE_OPT_TEMPLATE_MAX) goto toolong;
			t[len] = 4; t[len + 1] = 2;
			len += 2;
			break;
		case OPT_TS:
			if (len + 10 > ROSE_OPT_TEMPLATE_MAX) goto toolong;
			b->ts_off = (uint8_t)len;
			t[len] = 8; t[len + 1] = 10;
			/* TS values stay zero here: the kernel copies
			 * the original SYN's values (KEEP) or adds the
			 * bundle offset (OFFSET) at rewrite time. */
			len += 10;
			break;
		case OPT_NOP:
			if (len + 1 > ROSE_OPT_TEMPLATE_MAX) goto toolong;
			t[len] = 1;
			len += 1;
			break;
		case OPT_WS:
			if (len + 3 > ROSE_OPT_TEMPLATE_MAX) goto toolong;
			b->ws_off = (uint8_t)len;
			t[len] = 3; t[len + 1] = 3; t[len + 2] = p->wscale;
			len += 3;
			break;
		}
	}
	/* Pad to a 4-byte multiple with NOPs, the ordinary stack
	 * behaviour; the manager's walk accepts NOPs anywhere. */
	while (len & 3) {
		if (len + 1 > ROSE_OPT_TEMPLATE_MAX) goto toolong;
		t[len++] = 1;
	}
	b->opt_template_len = (uint8_t)len;
	return 0;
toolong:
	snprintf(err, err_len, "option template exceeds %d bytes",
		 ROSE_OPT_TEMPLATE_MAX);
	return -1;
}

/* ------------------------------------------------------------------ */
/* Canonical serialization + digest                                   */
/* ------------------------------------------------------------------ */

/* The effective profile in canonical-fields form (the values as
 * the canonical serialization prints them). A42: the canonical
 * form serializes the RESOLVED values, the ones the settings
 * emitter actually emits, never the raw profile fields. Raw
 * serialization made the digest bind to spelling, not behaviour:
 * stack.default_ttl unset vs explicit 64 (the emitter resolves
 * both to the same sysctl value) and stack.ecn 1 vs 2 (the
 * emitter collapses both to "request ECN") produced identical
 * outputs with different digests, so the digest was not a
 * function of effective content. The resolutions applied here
 * are the emitter's own: ecn intent -> 1 for any nonzero;
 * default_ttl unset -> ttl_v4, or 64 when the profile carries no
 * TTL at all; rwnd_init unset -> window. The serialization
 * itself lives in rose_canonical.h, shared with the manager's
 * watch verifier: one definition, so a recompute
 * anywhere hashes exactly the bytes generation hashed. The form
 * tag is v5 (v2 changed the serialization for A42; v3 added the
 * rotation epoch, A50; v4 folded the provenance meta into the
 * digest, fix batch 2; v5 keeps derivation_mode in and takes
 * slice_sha256 back out, fix batch 3); digests are not
 * comparable across tags.
 */
static void canon_fields_of(const struct eff_profile *p,
			    struct rose_canon_fields *f)
{
	int i;

	memset(f, 0, sizeof(*f));
	f->profile_id = p->profile_id;
	f->revision = p->revision;
	f->epoch = p->identity_epoch;
	f->ttl_v4 = p->has_ttl ? p->ttl_v4 : 0;
	f->hop_limit_v6 = p->has_ttl ? p->hop_limit_v6 : 0;
	f->window = p->has_window ? p->window : 0;
	f->mss_v4 = p->has_template ? p->mss_v4 : 0;
	f->mss_v6 = p->has_template ? p->mss_v6 : 0;
	f->wscale = p->has_template ? p->wscale : 0;
	f->options[0] = '\0';
	for (i = 0; i < p->n_opts; i++) {
		if (i)
			strncat(f->options, ",",
				sizeof(f->options) - strlen(f->options) - 1);
		strncat(f->options, opt_name(p->opts[i]),
			sizeof(f->options) - strlen(f->options) - 1);
	}
	f->df_ipid_zero = p->df_ipid_zero;
	f->ts_offset_policy = p->ts_offset_policy;
	f->ts_offset = p->ts_offset;
	f->st_timestamps = p->st_timestamps;
	f->st_window_scaling = p->st_window_scaling;
	f->st_sack = p->st_sack;
	f->st_ecn = p->st_ecn > 0 ? 1L : 0L;
	f->st_default_ttl = p->st_default_ttl ? p->st_default_ttl
			    : (p->has_ttl ? p->ttl_v4 : 64);
	f->st_rwnd_init = p->st_rwnd_init ? p->st_rwnd_init
			  : (p->has_window ? p->window : 0);
	f->st_window_clamp = p->st_window_clamp;
	f->st_advmss_v4 = p->st_advmss_v4;
	f->st_advmss_v6 = p->st_advmss_v6;
	/* Form v5: derivation_mode is a digest input; slice_sha256
	 * is filled for the provenance record only and is not
	 * digested (fix batch 3). The values are the ones the
	 * emitter prints in the settings meta lines below, so a
	 * verifier reading those lines back fills the identical
	 * strings. */
	snprintf(f->derivation_mode, sizeof(f->derivation_mode), "%s",
		 derivation_mode_of(p));
	snprintf(f->slice_sha256, sizeof(f->slice_sha256), "%s",
		 p->slice_sha256);
}

static void canonical(const struct eff_profile *p, char *buf, size_t len)
{
	struct rose_canon_fields f;

	canon_fields_of(p, &f);
	rose_canonical_serialize(&f, buf, len);
}

static void ja4t_of(const struct eff_profile *p, char *buf, size_t len)
{
	char kinds[128] = "";
	int i;

	for (i = 0; i < p->n_opts; i++) {
		int k = 0;

		switch (p->opts[i]) {
		case OPT_MSS: k = 2; break;
		case OPT_WS: k = 3; break;
		case OPT_SACK: k = 4; break;
		case OPT_TS: k = 8; break;
		case OPT_NOP: k = 1; break;
		}
		{
			char tmp[8];

			snprintf(tmp, sizeof(tmp), "%s%d", i ? "-" : "", k);
			strncat(kinds, tmp, sizeof(kinds) - strlen(kinds) - 1);
		}
	}
	snprintf(buf, len, "%u_%s_%u_%u",
		 p->has_window ? p->window : 0, kinds,
		 p->has_template ? p->mss_v4 : 0,
		 opts_contain(p, OPT_WS) ? p->wscale : 0);
}

/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* Settings verification                                */
/*                                                                    */
/* --verify-settings FILE authenticates a settings file the way an   */
/* applier must: the canonical fields are read back out of the file, */
/* the content digest is RECOMPUTED from them, and the file's        */
/* printed digest line is treated as a claim to check, never as the  */
/* check. The applied lines (sysctl/sockops/route) are likewise      */
/* claims: each must equal rose_derive_applied() over the            */
/* authenticated fields. On success the recomputed digest and the    */
/* DERIVED applied lines are printed (digest=..., then the ten       */
/* applied lines in settings format); appliers apply those lines     */
/* and nothing else, so no edit to the file can reach the stack:     */
/* editing a canon.* line breaks the digest, editing an applied      */
/* line breaks the derivation check, editing the printed digest      */
/* breaks the comparison. Exit codes: 0 authenticated;               */
/* GEN_EXIT_INVALID the content cannot be authenticated (missing     */
/* or unparsable field, or the recomputed digest differs from the    */
/* printed claim); GEN_EXIT_DIVERGENCE an applied line disagrees     */
/* with the authenticated content.                                   */
/* ------------------------------------------------------------------ */

/* the settings parser lives in rose_canonical.h, shared
 * with the manager (see the note there). */

static int verify_settings(const char *path)
{
	static char buf[65536];
	static struct set_kv kvs[128];
	struct rose_canon_fields f;
	struct rose_applied ap, printed;
	const char *claim;
	char canon[2048], hex[65];
	uint8_t dig[32];
	FILE *sf;
	size_t len;
	int n = 0, i;
	long v;
	unsigned long long uv;
	static const char hexd[] = "0123456789abcdef";

	sf = fopen(path, "rb");
	if (!sf) {
		fprintf(stderr, "rose_gen: verify-settings: cannot "
			"open %s\n", path);
		return GEN_EXIT_INVALID;
	}
	len = fread(buf, 1, sizeof(buf) - 1, sf);
	if (ferror(sf) || !feof(sf)) {
		fprintf(stderr, "rose_gen: verify-settings: %s is "
			"unreadable or too large\n", path);
		fclose(sf);
		return GEN_EXIT_INVALID;
	}
	fclose(sf);
	buf[len] = '\0';

	/* the shared parser (rose_canonical.h). This loop
	 * used to be a private copy with its own CRLF behaviour. */
	n = rose_parse_settings_buf(buf, kvs, 128);

	claim = set_get(kvs, n, "meta.content_digest_sha256");
	if (!claim || strlen(claim) != 64) {
		fprintf(stderr, "rose_gen: verify-settings: no "
			"well-formed printed digest to check against\n");
		return GEN_EXIT_INVALID;
	}

	memset(&f, 0, sizeof(f));
#define NEED_U32(field, key) do { \
		if (set_long(kvs, n, key, &v) != 0 || v < 0 || \
		    v > 4294967295L) { \
			fprintf(stderr, "rose_gen: verify-settings: " \
				"missing or invalid %s\n", key); \
			return GEN_EXIT_INVALID; \
		} \
		f.field = (uint32_t)v; } while (0)
#define NEED_LONG(field, key) do { \
		if (set_long(kvs, n, key, &v) != 0) { \
			fprintf(stderr, "rose_gen: verify-settings: " \
				"missing or invalid %s\n", key); \
			return GEN_EXIT_INVALID; \
		} \
		f.field = v; } while (0)
	NEED_U32(profile_id, "canon.profile_id");
	NEED_U32(revision, "canon.revision");
	if (set_ull(kvs, n, "canon.epoch", &uv) != 0) {
		fprintf(stderr, "rose_gen: verify-settings: missing "
			"or invalid canon.epoch\n");
		return GEN_EXIT_INVALID;
	}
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

		if (!o || !d || !t) {
			fprintf(stderr, "rose_gen: verify-settings: "
				"missing canon.options/df_ipid/ts_policy\n");
			return GEN_EXIT_INVALID;
		}
		snprintf(f.options, sizeof(f.options), "%s", o);
		if (strcmp(d, "keep") == 0)
			f.df_ipid_zero = 0;
		else if (strcmp(d, "df_set_ipid_zero") == 0)
			f.df_ipid_zero = 1;
		else {
			fprintf(stderr, "rose_gen: verify-settings: "
				"invalid canon.df_ipid '%s'\n", d);
			return GEN_EXIT_INVALID;
		}
		if (strcmp(t, "keep") == 0)
			f.ts_offset_policy = 0;
		else if (strcmp(t, "offset") == 0)
			f.ts_offset_policy = 1;
		else {
			fprintf(stderr, "rose_gen: verify-settings: "
				"invalid canon.ts_policy '%s'\n", t);
			return GEN_EXIT_INVALID;
		}
	}
	if (set_long(kvs, n, "canon.ts_offset", &v) != 0) {
		fprintf(stderr, "rose_gen: verify-settings: missing "
			"or invalid canon.ts_offset\n");
		return GEN_EXIT_INVALID;
	}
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

		if (!dm || !ss || !dv) {
			fprintf(stderr, "rose_gen: verify-settings: "
				"missing derivation provenance meta "
				"(pre-v5 settings "
				"cannot authenticate)\n");
			return GEN_EXIT_INVALID;
		}
		if (strcmp(dv, "v1") != 0) {
			fprintf(stderr, "rose_gen: verify-settings: "
				"unsupported meta.derivation_version '%s'\n",
				dv);
			return GEN_EXIT_INVALID;
		}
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
	if (strcmp(hex, claim) != 0) {
		fprintf(stderr, "rose_gen: verify-settings: recomputed "
			"digest %s does not match the printed claim %s; "
			"the printed digest is a claim, not the "
			"verification (EXT-AUDIT-1)\n", hex, claim);
		return GEN_EXIT_INVALID;
	}

	rose_derive_applied(&f, &ap);
	memset(&printed, 0, sizeof(printed));
#define CHECK_APPLIED(field, key) do { \
		if (set_long(kvs, n, key, &v) != 0) { \
			fprintf(stderr, "rose_gen: verify-settings: " \
				"missing applied line %s\n", key); \
			return GEN_EXIT_INVALID; \
		} \
		printed.field = v; \
		if (printed.field != ap.field) { \
			fprintf(stderr, "rose_gen: verify-settings: " \
				"applied line %s=%ld disagrees with the " \
				"authenticated content (derived %ld); " \
				"refusing (EXT-AUDIT-1)\n", \
				key, printed.field, ap.field); \
			return GEN_EXIT_DIVERGENCE; \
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

	printf("digest=%s\n", hex);
	printf("sysctl.net.ipv4.tcp_timestamps=%ld\n", ap.tcp_timestamps);
	printf("sysctl.net.ipv4.tcp_window_scaling=%ld\n",
	       ap.tcp_window_scaling);
	printf("sysctl.net.ipv4.tcp_sack=%ld\n", ap.tcp_sack);
	printf("sysctl.net.ipv4.tcp_ecn=%ld\n", ap.tcp_ecn);
	printf("sysctl.net.ipv4.ip_default_ttl=%ld\n", ap.ip_default_ttl);
	printf("sockops.rwnd_init_packets=%ld\n", ap.rwnd_init_packets);
	printf("sockops.window_clamp=%ld\n", ap.window_clamp);
	printf("sockops.needs_ecn=%ld\n", ap.needs_ecn);
	printf("route.advmss_v4=%ld\n", ap.advmss_v4);
	printf("route.advmss_v6=%ld\n", ap.advmss_v6);
	return 0;
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s --profile P.json [--populations POP.json] "
		"--out-prefix PREFIX [--identity-secret FILE] [--epoch N] [--check-only]\n"
		"       [--expect-slice-sha256 HEX]\n"
		"       %s --verify-settings SETTINGS\n", argv0, argv0);
}

static int write_file(const char *path, const void *data, size_t len)
{
	FILE *f = fopen(path, "wb");

	if (!f)
		return -1;
	if (len && fwrite(data, 1, len, f) != len) {
		fclose(f);
		return -1;
	}
	fclose(f);
	return 0;
}

int main(int argc, char **argv)
{
	const char *profile_path = NULL, *pop_path = NULL;
	const char *prefix = NULL;
	const char *expect_slice_sha = NULL;
	int check_only = 0, i, rc;
	struct eff_profile p;
	const struct jm_node *popdoc = NULL;
	char err[512] = "";
	struct rose_bundle b;
	char canon[2048], ja4t[200], path[1024];
	uint8_t digest[32];
	char digest_hex[65];
	static const char hexd[] = "0123456789abcdef";
	FILE *sf;

	if (argc >= 2 && strcmp(argv[1], "--verify-settings") == 0) {
		if (argc != 3) {
			usage(argv[0]);
			return 1;
		}
		return verify_settings(argv[2]);
	}

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc)
			profile_path = argv[++i];
		else if (strcmp(argv[i], "--populations") == 0 && i + 1 < argc)
			pop_path = argv[++i];
		else if (strcmp(argv[i], "--out-prefix") == 0 && i + 1 < argc)
			prefix = argv[++i];
		else if (strcmp(argv[i], "--identity-secret") == 0 &&
			 i + 1 < argc)
			gen_identity_secret_path = argv[++i];
		else if (strcmp(argv[i], "--epoch") == 0 && i + 1 < argc) {
			gen_epoch = strtoull(argv[++i], NULL, 0);
			gen_epoch_set = 1;
		}
		else if (strcmp(argv[i], "--device-mac") == 0 &&
			 i + 1 < argc) {
			const char *m = argv[++i];
			int k, ok = strlen(m) == 17;

			for (k = 0; k < 6 && ok; k++) {
				unsigned int v = 0;

				if (sscanf(m + k * 3, "%2x", &v) != 1)
					ok = 0;
				else if (k < 5 && m[k * 3 + 2] != ':')
					ok = 0;
				else
					gen_device_mac[k] = (uint8_t)v;
			}
			if (!ok) {
				fprintf(stderr, "rose_gen: --device-mac "
					"'%s' is not a MAC address "
					"(aa:bb:cc:dd:ee:ff)\n", m);
				return 1;
			}
			gen_device_mac_set = 1;
		}
		else if (strcmp(argv[i], "--expect-slice-sha256") == 0 &&
			 i + 1 < argc)
			expect_slice_sha = argv[++i];
		else if (strcmp(argv[i], "--check-only") == 0)
			check_only = 1;
		else {
			usage(argv[0]);
			return 1;
		}
	}
	if (!profile_path || (!prefix && !check_only)) {
		usage(argv[0]);
		return 1;
	}

	/* The slice pin: checked before
	 * the profile is even parsed, so a mismatch refuses before
	 * any output exists and is never masked by a profile error.
	 * The pin is the consuming flow's out-of-band record of the
	 * slice drawn for the epoch being stamped. */
	if (expect_slice_sha) {
		char want[65], got[65];
		size_t wi;

		if (strlen(expect_slice_sha) != 64) {
			fprintf(stderr, "rose_gen: --expect-slice-sha256 "
				"'%s' is not a 64-char SHA-256 hex\n",
				expect_slice_sha);
			return 1;
		}
		for (wi = 0; wi < 64; wi++) {
			char c = expect_slice_sha[wi];

			if (c >= 'A' && c <= 'F')
				c = (char)(c - 'A' + 'a');
			if (!((c >= '0' && c <= '9') ||
			      (c >= 'a' && c <= 'f'))) {
				fprintf(stderr, "rose_gen: "
					"--expect-slice-sha256 '%s' is not "
					"hex\n", expect_slice_sha);
				return 1;
			}
			want[wi] = c;
		}
		want[64] = '\0';
		if (hash_file_hex(profile_path, got) != 0) {
			fprintf(stderr, "rose_gen: cannot read profile "
				"%s to check the slice pin\n", profile_path);
			return GEN_EXIT_INVALID;
		}
		if (strcmp(got, want) != 0) {
			fprintf(stderr, "rose_gen: SLICE_PIN_MISMATCH: "
				"profile %s hashes to %s, but the expected "
				"slice pin is %s; refusing to generate "
				"(the pin is the consuming flow's record "
				"of the slice drawn for the epoch being "
				"stamped; this file is not that slice)\n",
				profile_path, got, want);
			return GEN_EXIT_INVALID;
		}
		fprintf(stderr, "rose_gen: slice pin verified "
			"(sha256 %s)\n", got);
	}

	if (load_profile(profile_path, &p, &popdoc, pop_path,
			 err, sizeof(err)) != 0) {
		fprintf(stderr, "rose_gen: %s\n", err);
		return GEN_EXIT_INVALID;
	}
	if (p.identity_mode) {
		fprintf(stderr, "rose_gen: identity-seeded generation "
			"(epoch %llu)%s\n",
			(unsigned long long)p.identity_epoch,
			p.sample_seed_present
				? "; profile sample.seed ignored (A38)"
				: "");
		if (p.identity_ts_drawn)
			fprintf(stderr, "rose_gen: ts_offset drawn from "
				"the identity seed stream (A44)\n");
	}
	rc = check_ranges(&p, err, sizeof(err));
	if (rc != 0) {
		fprintf(stderr, "rose_gen: invalid profile: %s\n", err);
		return rc;
	}
	rc = check_coherence(&p, err, sizeof(err));
	if (rc != 0) {
		fprintf(stderr, "rose_gen: DIVERGENCE: %s\n", err);
		return rc;
	}

	/* Bundle derivation. */
	memset(&b, 0, sizeof(b));
	b.magic = ROSE_MAGIC;
	b.abi_version = ROSE_ABI_VERSION;
	b.flags = ROSE_BUNDLE_F_VALID;
	b.profile_id = p.profile_id;
	b.profile_revision = p.revision;
	b.profile_epoch = p.identity_epoch;
	b.df_policy = p.df_ipid_zero ? ROSE_DF_SET : ROSE_DF_KEEP;
	b.ipid_policy = p.df_ipid_zero ? ROSE_IPID_ZERO_WHEN_DF
				       : ROSE_IPID_KEEP;
	b.sack_policy = ROSE_SACK_AS_TEMPLATE;
	b.ts_policy = p.ts_offset_policy ? ROSE_TS_OFFSET : ROSE_TS_KEEP;
	b.ts_offset = p.ts_offset_policy ? p.ts_offset : 0;
	b.ecn_policy = ROSE_ECN_KEEP;
	if (p.has_ttl) {
		b.enable_flags |= ROSE_EN_TTL | ROSE_EN_HOP_LIMIT;
		b.ttl_v4 = p.ttl_v4;
		b.hop_limit_v6 = p.hop_limit_v6;
	}
	if (p.has_window) {
		b.enable_flags |= ROSE_EN_WINDOW;
		b.tcp_window = p.window;
	}
	if (p.has_template) {
		b.enable_flags |= ROSE_EN_SYN_TEMPLATE;
		b.mss_v4 = p.mss_v4;
		b.mss_v6 = p.mss_v6;
		b.wscale = p.wscale;
		if (build_template(&p, &b, err, sizeof(err)) != 0) {
			fprintf(stderr, "rose_gen: %s\n", err);
			return GEN_EXIT_INVALID;
		}
	} else {
		b.mss_off = b.ws_off = b.ts_off = ROSE_OFF_NONE;
	}

	/* Content digest over the effective profile. NOTE: the bundle
	 * derivation above must not silently outrun the manager: the
	 * policy values written here (df/ipid pair, ts offset) are
	 * exactly the ones the manager's validate_bundle accepts as of
	 * the Phase 2 ABI extension; a bundle the manager refuses is a
	 * generator bug, and the generator tests exercise the real
	 * manager against generated bundles. */
	canonical(&p, canon, sizeof(canon));
	rose_sha256((const uint8_t *)canon, strlen(canon), digest);
	memcpy(b.profile_digest, digest, 16);
	for (i = 0; i < 32; i++) {
		digest_hex[i * 2] = hexd[digest[i] >> 4];
		digest_hex[i * 2 + 1] = hexd[digest[i] & 0xf];
	}
	digest_hex[64] = '\0';
	ja4t_of(&p, ja4t, sizeof(ja4t));

	if (check_only) {
		printf("rose_gen: profile %u rev %u coherent; ja4t=%s "
		       "digest=%s%s\n", p.profile_id, p.revision, ja4t,
		       digest_hex,
		       p.sampled_shape[0] ? " (sampled shape: " : "");
		if (p.sampled_shape[0])
			printf("rose_gen: sampled shape %s)\n",
			       p.sampled_shape);
		return 0;
	}

	snprintf(path, sizeof(path), "%s.bundle.bin", prefix);
	if (write_file(path, &b, sizeof(b)) != 0) {
		perror("rose_gen: write bundle");
		return 1;
	}
	snprintf(path, sizeof(path), "%s.settings", prefix);
	sf = fopen(path, "w");
	if (!sf) {
		perror("rose_gen: write settings");
		return 1;
	}
	{
		/* the settings file carries the
		 * canonical fields themselves (the canon.* lines),
		 * so any verifier can recompute the content digest
		 * from this file alone. The applied lines below are
		 * printed FROM rose_derive_applied() over those
		 * fields, the same derivation every verifier runs;
		 * generation and verification cannot drift apart
		 * because both read one shared definition
		 * (rose_canonical.h). */
		struct rose_canon_fields cf;
		struct rose_applied ap;

		canon_fields_of(&p, &cf);
		rose_derive_applied(&cf, &ap);
		fprintf(sf,
			"# Rose coherence settings, generated by rose_gen; do not\n"
			"# edit by hand. Regenerate from the profile instead: the\n"
			"# content digest below binds this file to the bundle, and\n"
			"# appliers recompute it from the canon.* lines before\n"
			"# anything is applied (EXT-AUDIT-1).\n"
			"meta.profile_id=%u\n"
			"meta.profile_revision=%u\n"
			"meta.content_digest_sha256=%s\n"
			"meta.ja4t=%s\n"
			"meta.slice_sha256=%s\n"
			"meta.derivation_mode=%s\n"
			"meta.derivation_version=v1\n"
			"canon.profile_id=%u\n"
			"canon.revision=%u\n"
			"canon.epoch=%llu\n"
			"canon.ttl_v4=%u\n"
			"canon.hop_limit_v6=%u\n"
			"canon.window=%u\n"
			"canon.mss_v4=%u\n"
			"canon.mss_v6=%u\n"
			"canon.wscale=%u\n"
			"canon.options=%s\n"
			"canon.df_ipid=%s\n"
			"canon.ts_policy=%s\n"
			"canon.ts_offset=%d\n"
			"canon.stack.timestamps=%ld\n"
			"canon.stack.window_scaling=%ld\n"
			"canon.stack.sack=%ld\n"
			"canon.stack.ecn=%ld\n"
			"canon.stack.default_ttl=%ld\n"
			"canon.stack.rwnd_init=%ld\n"
			"canon.stack.window_clamp=%ld\n"
			"canon.stack.route_advmss_v4=%ld\n"
			"canon.stack.route_advmss_v6=%ld\n"
			"sysctl.net.ipv4.tcp_timestamps=%ld\n"
			"sysctl.net.ipv4.tcp_window_scaling=%ld\n"
			"sysctl.net.ipv4.tcp_sack=%ld\n"
			"sysctl.net.ipv4.tcp_ecn=%ld\n"
			"sysctl.net.ipv4.ip_default_ttl=%ld\n"
			"sockops.rwnd_init_packets=%ld\n"
			"sockops.window_clamp=%ld\n"
			"sockops.needs_ecn=%ld\n"
			"route.advmss_v4=%ld\n"
			"route.advmss_v6=%ld\n",
			p.profile_id, p.revision, digest_hex, ja4t,
			p.slice_sha256, derivation_mode_of(&p),
			cf.profile_id, cf.revision,
			(unsigned long long)cf.epoch,
			cf.ttl_v4, cf.hop_limit_v6, cf.window,
			cf.mss_v4, cf.mss_v6, cf.wscale, cf.options,
			cf.df_ipid_zero ? "df_set_ipid_zero" : "keep",
			cf.ts_offset_policy ? "offset" : "keep",
			cf.ts_offset_policy ? cf.ts_offset : 0,
			cf.st_timestamps, cf.st_window_scaling, cf.st_sack,
			cf.st_ecn, cf.st_default_ttl, cf.st_rwnd_init,
			cf.st_window_clamp, cf.st_advmss_v4,
			cf.st_advmss_v6,
			ap.tcp_timestamps, ap.tcp_window_scaling,
			ap.tcp_sack, ap.tcp_ecn, ap.ip_default_ttl,
			ap.rwnd_init_packets, ap.window_clamp,
			ap.needs_ecn, ap.advmss_v4, ap.advmss_v6);
	}
	fclose(sf);

	snprintf(path, sizeof(path), "%s.expected", prefix);
	sf = fopen(path, "w");
	if (!sf) {
		perror("rose_gen: write expected");
		return 1;
	}
	fprintf(sf,
		"# Expected SYN signature for this profile, from the same\n"
		"# generation that produced the bundle and the settings.\n"
		"# The full p0f raw_sig is capture-derived (quirk bits are\n"
		"# a property of the wire, not the profile); what the\n"
		"# profile determines exactly is the JA4T string and the\n"
		"# p0f version/ittl/mss prefix.\n"
		"ja4t=%s\n"
		"p0f_ittl=%u\n"
		"p0f_prefix=4:%u+0:0:%u:\n",
		ja4t, p.has_ttl ? p.ttl_v4 : 0,
		p.has_ttl ? p.ttl_v4 : 0,
		p.has_template ? p.mss_v4 : 0);
	fclose(sf);

	printf("rose_gen: profile %u rev %u -> %s.bundle.bin, %s.settings, "
	       "%s.expected (ja4t=%s digest=%s)\n",
	       p.profile_id, p.revision, prefix, prefix, prefix, ja4t,
	       digest_hex);
	if (popdoc)
		jm_free((struct jm_node *)popdoc);
	return 0;
}