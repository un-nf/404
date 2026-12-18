/*
 * mk_bundle: build a rose_bundle binary for tests and development.
 *
 * TEST-ONLY (A76 ruling): this tool is a lab fixture builder. It is
 * not a production path and must never ship as one; production
 * bundles come from rose_gen under the A64 stock guard.
 *
 * In production the bundle is generated from the STATIC profile by the
 * profile generator (Phase 2). This tool hand-builds bundles with named
 * ordinary-device layouts so the wire behaviour can be tested now.
 *
 * Layouts (population samples from real p0f signature populations, used
 * as normalization targets, NOT impersonation: plan section 8):
 *   linux    MSS, SACK, TS, NOP, WS   (typical Linux desktop SYN)
 *   windows  MSS, NOP, WS, NOP, NOP, SACK (typical Windows desktop SYN)
 *
 * Modes:
 *   (default)  valid bundle from the options below
 *   --zero     all-zero 104-byte file (regression fixture: must be
 *              rejected by the manager and ignored by the kernel)
 *   --invalid  valid bundle with the VALID flag cleared (fixture)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "rose_abi.h"
#include "sha256.h"

static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s --out FILE [--layout linux|windows] "
		"[--profile-id N] [--revision N] [--ttl N] [--hop N] "
		"[--window N] [--mss N] [--mss6 N] [--wscale N] "
		"[--seed STRING] [--zero] [--invalid]\n",
		argv0);
}

int main(int argc, char **argv)
{
	struct rose_bundle b;
	const char *out = NULL;
	const char *layout = "linux";
	const char *seed = "rose-test-profile";
	int zero = 0, invalid = 0;
	int pad = 0, pad_zero = 0, disable_window = 0;
	int i;
	FILE *f;
	uint8_t digest[32];

	memset(&b, 0, sizeof(b));
	b.magic = ROSE_MAGIC;
	b.abi_version = ROSE_ABI_VERSION;
	b.flags = ROSE_BUNDLE_F_VALID;
	b.profile_id = 1;
	b.profile_revision = 1;
	b.enable_flags = ROSE_EN_TTL | ROSE_EN_HOP_LIMIT | ROSE_EN_WINDOW |
			 ROSE_EN_SYN_TEMPLATE;
	b.ttl_v4 = 64;
	b.hop_limit_v6 = 64;
	b.tcp_window = 64240;
	b.mss_v4 = 1460;
	b.mss_v6 = 1440;
	b.wscale = 7;
	b.ts_policy = ROSE_TS_KEEP;
	b.mss_off = ROSE_OFF_NONE;
	b.ws_off = ROSE_OFF_NONE;
	b.ts_off = ROSE_OFF_NONE;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
			out = argv[++i];
		else if (strcmp(argv[i], "--layout") == 0 && i + 1 < argc)
			layout = argv[++i];
		else if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc)
			seed = argv[++i];
		else if (strcmp(argv[i], "--profile-id") == 0 && i + 1 < argc)
			b.profile_id = (uint32_t)strtoul(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--revision") == 0 && i + 1 < argc)
			b.profile_revision = (uint32_t)strtoul(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--epoch") == 0 && i + 1 < argc)
			b.profile_epoch = strtoull(argv[++i], NULL, 0);
		else if (strcmp(argv[i], "--ttl") == 0 && i + 1 < argc) {
			unsigned long v = strtoul(argv[++i], NULL, 0);
			if (v < 1 || v > 254) {
				fprintf(stderr, "mk_bundle: --ttl %lu out of "
					"range 1..254 (255 is refused: "
					"infrastructure value, plan 0b)\n", v);
				return 1;
			}
			b.ttl_v4 = (uint8_t)v;
		}
		else if (strcmp(argv[i], "--hop") == 0 && i + 1 < argc) {
			unsigned long v = strtoul(argv[++i], NULL, 0);
			if (v < 1 || v > 255) {
				fprintf(stderr, "mk_bundle: --hop %lu out of range\n", v);
				return 1;
			}
			b.hop_limit_v6 = (uint8_t)v;
		}
		else if (strcmp(argv[i], "--window") == 0 && i + 1 < argc) {
			unsigned long v = strtoul(argv[++i], NULL, 0);
			if (v < 1 || v > 65535) {
				fprintf(stderr, "mk_bundle: --window %lu out of range 1..65535\n", v);
				return 1;
			}
			b.tcp_window = (uint16_t)v;
		}
		else if (strcmp(argv[i], "--mss") == 0 && i + 1 < argc) {
			unsigned long v = strtoul(argv[++i], NULL, 0);
			if (v < 1 || v > 1460) {
				fprintf(stderr, "mk_bundle: --mss %lu out of range 1..1460\n", v);
				return 1;
			}
			b.mss_v4 = (uint16_t)v;
		}
		else if (strcmp(argv[i], "--mss6") == 0 && i + 1 < argc) {
			unsigned long v = strtoul(argv[++i], NULL, 0);
			if (v < 1 || v > 1460) {
				fprintf(stderr, "mk_bundle: --mss6 %lu out of range\n", v);
				return 1;
			}
			b.mss_v6 = (uint16_t)v;
		}
		else if (strcmp(argv[i], "--wscale") == 0 && i + 1 < argc) {
			unsigned long v = strtoul(argv[++i], NULL, 0);
			if (v > 14) {
				fprintf(stderr, "mk_bundle: --wscale %lu out of range 0..14\n", v);
				return 1;
			}
			b.wscale = (uint8_t)v;
		}
		else if (strcmp(argv[i], "--pad") == 0 && i + 1 < argc)
			pad = atoi(argv[++i]);
		else if (strcmp(argv[i], "--pad-zero") == 0 && i + 1 < argc)
			pad_zero = atoi(argv[++i]);
		else if (strcmp(argv[i], "--disable-window") == 0)
			disable_window = 1;
		else if (strcmp(argv[i], "--zero") == 0)
			zero = 1;
		else if (strcmp(argv[i], "--invalid") == 0)
			invalid = 1;
		else {
			usage(argv[0]);
			return 1;
		}
	}
	if (!out) {
		usage(argv[0]);
		return 1;
	}

	if (zero) {
		memset(&b, 0, sizeof(b));
	} else {
		uint8_t *t = b.opt_template;

		if (strcmp(layout, "linux") == 0) {
			/* MSS, SACK, TS, NOP, WS : 4+2+10+1+3 = 20 bytes */
			t[0] = 2; t[1] = 4;
			t[2] = (uint8_t)(b.mss_v4 >> 8);
			t[3] = (uint8_t)(b.mss_v4 & 0xff);
			t[4] = 4; t[5] = 2;
			t[6] = 8; t[7] = 10; /* TS values patched by kernel */
			t[16] = 1; /* NOP */
			t[17] = 3; t[18] = 3; t[19] = b.wscale;
			b.opt_template_len = 20;
			b.mss_off = 0;
			b.ts_off = 6;
			b.ws_off = 17;
		} else if (strcmp(layout, "mssonly") == 0) {
			/* MSS only: 4 bytes (resize-matrix fixture) */
			t[0] = 2; t[1] = 4;
			t[2] = (uint8_t)(b.mss_v4 >> 8);
			t[3] = (uint8_t)(b.mss_v4 & 0xff);
			b.opt_template_len = 4;
			b.mss_off = 0;
		} else if (strcmp(layout, "msssack") == 0) {
			/* MSS, SACK, NOP, NOP: 8 bytes (resize-matrix fixture) */
			t[0] = 2; t[1] = 4;
			t[2] = (uint8_t)(b.mss_v4 >> 8);
			t[3] = (uint8_t)(b.mss_v4 & 0xff);
			t[4] = 4; t[5] = 2;
			t[6] = 1; t[7] = 1;
			b.opt_template_len = 8;
			b.mss_off = 0;
		} else if (strcmp(layout, "windows") == 0) {
			/* MSS, NOP, WS, NOP, NOP, SACK : 4+1+3+1+1+2 = 12 */
			t[0] = 2; t[1] = 4;
			t[2] = (uint8_t)(b.mss_v4 >> 8);
			t[3] = (uint8_t)(b.mss_v4 & 0xff);
			t[4] = 1; /* NOP */
			t[5] = 3; t[6] = 3; t[7] = b.wscale;
			t[8] = 1; /* NOP */
			t[9] = 1; /* NOP */
			t[10] = 4; t[11] = 2;
			b.opt_template_len = 12;
			b.mss_off = 0;
			b.ws_off = 5;
			b.ts_off = ROSE_OFF_NONE;
		} else {
			fprintf(stderr, "mk_bundle: unknown layout %s\n",
				layout);
			return 1;
		}
		if (pad > 0) {
			/* NOP-pad the template (resize-matrix fixtures):
			 * total must stay <= 40 and 4-byte aligned. */
			int newlen = b.opt_template_len + pad;
			int k;

			if (newlen > 40 || (newlen & 3) != 0) {
				fprintf(stderr,
					"mk_bundle: --pad %d gives bad length %d\n",
					pad, newlen);
				return 1;
			}
			for (k = b.opt_template_len; k < newlen; k++)
				b.opt_template[k] = 1; /* NOP */
			b.opt_template_len = (uint8_t)newlen;
		}
		if (pad_zero > 0) {
			/* Zero-pad the template: the first zero byte is
			 * EOL, the rest are zero padding (the manager's
			 * template walk requires exactly this shape after
			 * EOL). The added words are 0x0000, so a template
			 * that otherwise matches the original options is
			 * checksum-NEUTRAL while changing the length:
			 * the A21 regression fixture. NOP padding (--pad)
			 * cannot express this, which is why the neutral
			 * case shipped untested until adversary pass 2. */
			int newlen = b.opt_template_len + pad_zero;
			int k;

			if (newlen > 40 || (newlen & 3) != 0) {
				fprintf(stderr,
					"mk_bundle: --pad-zero %d gives bad length %d\n",
					pad_zero, newlen);
				return 1;
			}
			for (k = b.opt_template_len; k < newlen; k++)
				b.opt_template[k] = 0; /* EOL, then zeros */
			b.opt_template_len = (uint8_t)newlen;
		}
		if (disable_window)
			b.enable_flags &= ~ROSE_EN_WINDOW;
		rose_sha256((const uint8_t *)seed, strlen(seed), digest);
		memcpy(b.profile_digest, digest, 16);
		if (invalid)
			b.flags &= ~ROSE_BUNDLE_F_VALID;
	}

	f = fopen(out, "wb");
	if (!f) {
		perror("mk_bundle: fopen");
		return 1;
	}
	if (fwrite(&b, 1, sizeof(b), f) != sizeof(b)) {
		perror("mk_bundle: fwrite");
		fclose(f);
		return 1;
	}
	fclose(f);
	printf("mk_bundle: wrote %s (%zu bytes, layout=%s ttl=%u window=%u "
	       "mss=%u wscale=%u revision=%u%s%s)\n",
	       out, sizeof(b), layout, b.ttl_v4, b.tcp_window, b.mss_v4,
	       b.wscale, b.profile_revision, zero ? " ZERO" : "",
	       invalid ? " INVALID-FLAG" : "");
	return 0;
}