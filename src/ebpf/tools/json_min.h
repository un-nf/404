/*
 * json_min: a small, strict JSON parser for Rose tooling.
 *
 * Why this exists: the profile generator (rose_gen) consumes STATIC-
 * shaped profile JSON, and mikan has no python3 and no jq. The rest of
 * the Rose codebase is C; introducing a scripting runtime for one
 * config file would be a new dependency the distro (Phase 4) would
 * have to carry. This parser covers the full JSON grammar (objects,
 * arrays, strings with escapes, numbers, true/false/null) into a tiny
 * DOM, with hard limits so a hostile or broken profile fails closed:
 * nesting depth, node count, and string length are all bounded, and
 * any trailing garbage after the top-level value is an error.
 *
 * It is a parser, not a validator: schema checks live in rose_gen.
 */
#pragma once

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define JM_MAX_DEPTH 24
/* 16384 since the VALUES batch: the licensed populations
 * file carries ~580 shapes with per-shape provenance and
 * parses to ~10.2k nodes. The bound stays a hard fail-closed
 * limit, and read_all()'s 1 MiB input cap still applies. */
#define JM_MAX_NODES 16384
#define JM_MAX_STRING 1024

enum jm_type { JM_NULL, JM_BOOL, JM_NUM, JM_STR, JM_ARR, JM_OBJ };

struct jm_node {
	enum jm_type type;
	double num;		/* JM_NUM */
	int boolean;		/* JM_BOOL */
	char *str;		/* JM_STR (owned) */
	struct jm_node **items;	/* JM_ARR / JM_OBJ values */
	char **keys;		/* JM_OBJ keys (owned), NULL for JM_ARR */
	size_t count;
};

struct jm_parser {
	const char *p;
	const char *err;
	int nodes;
};

static void jm_free(struct jm_node *n)
{
	size_t i;

	if (!n)
		return;
	for (i = 0; i < n->count; i++) {
		jm_free(n->items[i]);
		if (n->keys)
			free(n->keys[i]);
	}
	free(n->items);
	free(n->keys);
	free(n->str);
	free(n);
}

static struct jm_node *jm_new(struct jm_parser *ps, enum jm_type t)
{
	struct jm_node *n;

	if (++ps->nodes > JM_MAX_NODES) {
		ps->err = "node limit exceeded";
		return NULL;
	}
	n = calloc(1, sizeof(*n));
	if (n)
		n->type = t;
	return n;
}

static void jm_skip_ws(struct jm_parser *ps)
{
	while (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' ||
	       *ps->p == '\r')
		ps->p++;
}

static int jm_hex4(struct jm_parser *ps, unsigned *out)
{
	unsigned v = 0;
	int i;

	for (i = 0; i < 4; i++) {
		char c = ps->p[i];
		v <<= 4;
		if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
		else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
		else return -1;
	}
	ps->p += 4;
	*out = v;
	return 0;
}

/* Parse a string starting at the opening quote. Returns an owned
 * buffer with UTF-8 for \u escapes (BMP only; surrogate pairs are
 * combined when well-formed, lone surrogates become U+FFFD). */
static char *jm_parse_string_raw(struct jm_parser *ps)
{
	char *buf = malloc(JM_MAX_STRING);
	size_t len = 0;

	if (!buf)
		return NULL;
	if (*ps->p != '"') {
		ps->err = "expected string";
		goto fail;
	}
	ps->p++;
	while (*ps->p && *ps->p != '"') {
		unsigned char c = (unsigned char)*ps->p;
		uint32_t cp;

		if (c == '\\') {
			ps->p++;
			switch (*ps->p) {
			case '"': cp = '"'; ps->p++; break;
			case '\\': cp = '\\'; ps->p++; break;
			case '/': cp = '/'; ps->p++; break;
			case 'b': cp = '\b'; ps->p++; break;
			case 'f': cp = '\f'; ps->p++; break;
			case 'n': cp = '\n'; ps->p++; break;
			case 'r': cp = '\r'; ps->p++; break;
			case 't': cp = '\t'; ps->p++; break;
			case 'u': {
				unsigned u;
				ps->p++;
				if (jm_hex4(ps, &u) != 0) {
					ps->err = "bad \\u escape";
					goto fail;
				}
				cp = u;
				if (u >= 0xD800 && u <= 0xDBFF &&
				    ps->p[0] == '\\' && ps->p[1] == 'u') {
					unsigned lo;
					ps->p += 2;
					if (jm_hex4(ps, &lo) == 0 &&
					    lo >= 0xDC00 && lo <= 0xDFFF)
						cp = 0x10000 +
						     ((u - 0xD800) << 10) +
						     (lo - 0xDC00);
					else
						cp = 0xFFFD;
				} else if (u >= 0xDC00 && u <= 0xDFFF) {
					cp = 0xFFFD;
				}
				break;
			}
			default:
				ps->err = "bad escape";
				goto fail;
			}
		} else if (c < 0x20) {
			ps->err = "control character in string";
			goto fail;
		} else {
			cp = c;
			ps->p++;
		}
		/* Encode cp as UTF-8. */
		{
			char enc[4];
			int en;

			if (cp < 0x80) { enc[0] = (char)cp; en = 1; }
			else if (cp < 0x800) {
				enc[0] = (char)(0xC0 | (cp >> 6));
				enc[1] = (char)(0x80 | (cp & 0x3F));
				en = 2;
			} else if (cp < 0x10000) {
				enc[0] = (char)(0xE0 | (cp >> 12));
				enc[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
				enc[2] = (char)(0x80 | (cp & 0x3F));
				en = 3;
			} else {
				enc[0] = (char)(0xF0 | (cp >> 18));
				enc[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
				enc[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
				enc[3] = (char)(0x80 | (cp & 0x3F));
				en = 4;
			}
			if (len + (size_t)en >= JM_MAX_STRING) {
				ps->err = "string too long";
				goto fail;
			}
			memcpy(buf + len, enc, (size_t)en);
			len += (size_t)en;
		}
	}
	if (*ps->p != '"') {
		ps->err = "unterminated string";
		goto fail;
	}
	ps->p++;
	buf[len] = '\0';
	return buf;
fail:
	free(buf);
	return NULL;
}

static struct jm_node *jm_parse_value(struct jm_parser *ps, int depth);

static int jm_push(struct jm_node *arr, struct jm_node *val, char *key)
{
	struct jm_node **ni;
	char **nk = NULL;

	ni = realloc(arr->items, (arr->count + 1) * sizeof(*ni));
	if (!ni)
		return -1;
	arr->items = ni;
	if (arr->type == JM_OBJ) {
		nk = realloc(arr->keys, (arr->count + 1) * sizeof(*nk));
		if (!nk)
			return -1;
		arr->keys = nk;
		arr->keys[arr->count] = key;
	}
	arr->items[arr->count] = val;
	arr->count++;
	return 0;
}

static struct jm_node *jm_parse_value(struct jm_parser *ps, int depth)
{
	struct jm_node *n;

	if (depth > JM_MAX_DEPTH) {
		ps->err = "nesting too deep";
		return NULL;
	}
	jm_skip_ws(ps);
	if (*ps->p == '{') {
		ps->p++;
		n = jm_new(ps, JM_OBJ);
		if (!n)
			return NULL;
		jm_skip_ws(ps);
		if (*ps->p == '}') {
			ps->p++;
			return n;
		}
		for (;;) {
			char *key;
			struct jm_node *val;

			jm_skip_ws(ps);
			key = jm_parse_string_raw(ps);
			if (!key) {
				jm_free(n);
				return NULL;
			}
			jm_skip_ws(ps);
			if (*ps->p != ':') {
				ps->err = "expected ':'";
				free(key);
				jm_free(n);
				return NULL;
			}
			ps->p++;
			val = jm_parse_value(ps, depth + 1);
			if (!val) {
				free(key);
				jm_free(n);
				return NULL;
			}
			if (jm_push(n, val, key) != 0) {
				free(key);
				jm_free(val);
				jm_free(n);
				ps->err = "out of memory";
				return NULL;
			}
			jm_skip_ws(ps);
			if (*ps->p == ',') {
				ps->p++;
				continue;
			}
			if (*ps->p == '}') {
				ps->p++;
				return n;
			}
			ps->err = "expected ',' or '}'";
			jm_free(n);
			return NULL;
		}
	}
	if (*ps->p == '[') {
		ps->p++;
		n = jm_new(ps, JM_ARR);
		if (!n)
			return NULL;
		jm_skip_ws(ps);
		if (*ps->p == ']') {
			ps->p++;
			return n;
		}
		for (;;) {
			struct jm_node *val = jm_parse_value(ps, depth + 1);

			if (!val) {
				jm_free(n);
				return NULL;
			}
			if (jm_push(n, val, NULL) != 0) {
				jm_free(val);
				jm_free(n);
				ps->err = "out of memory";
				return NULL;
			}
			jm_skip_ws(ps);
			if (*ps->p == ',') {
				ps->p++;
				continue;
			}
			if (*ps->p == ']') {
				ps->p++;
				return n;
			}
			ps->err = "expected ',' or ']'";
			jm_free(n);
			return NULL;
		}
	}
	if (*ps->p == '"') {
		char *s = jm_parse_string_raw(ps);

		if (!s)
			return NULL;
		n = jm_new(ps, JM_STR);
		if (!n) {
			free(s);
			return NULL;
		}
		n->str = s;
		return n;
	}
	if (strncmp(ps->p, "true", 4) == 0) {
		ps->p += 4;
		n = jm_new(ps, JM_BOOL);
		if (n)
			n->boolean = 1;
		return n;
	}
	if (strncmp(ps->p, "false", 5) == 0) {
		ps->p += 5;
		n = jm_new(ps, JM_BOOL);
		if (n)
			n->boolean = 0;
		return n;
	}
	if (strncmp(ps->p, "null", 4) == 0) {
		ps->p += 4;
		return jm_new(ps, JM_NULL);
	}
	if ((*ps->p >= '0' && *ps->p <= '9') || *ps->p == '-') {
		char *end;
		double d = strtod(ps->p, &end);

		if (end == ps->p) {
			ps->err = "bad number";
			return NULL;
		}
		ps->p = end;
		n = jm_new(ps, JM_NUM);
		if (n)
			n->num = d;
		return n;
	}
	ps->err = "unexpected character";
	return NULL;
}

/* Parse a complete JSON document. Returns the root node (caller frees
 * with jm_free) or NULL with *err set. Trailing garbage is an error. */
static struct jm_node *jm_parse(const char *text, const char **err)
{
	struct jm_parser ps = { .p = text, .err = NULL, .nodes = 0 };
	struct jm_node *root = jm_parse_value(&ps, 0);

	if (!root) {
		if (err)
			*err = ps.err ? ps.err : "parse error";
		return NULL;
	}
	jm_skip_ws(&ps);
	if (*ps.p != '\0') {
		jm_free(root);
		if (err)
			*err = "trailing garbage after document";
		return NULL;
	}
	return root;
}

/* Object lookup: returns the value node for key, or NULL. */
static const struct jm_node *jm_get(const struct jm_node *obj,
				    const char *key)
{
	size_t i;

	if (!obj || obj->type != JM_OBJ)
		return NULL;
	for (i = 0; i < obj->count; i++)
		if (strcmp(obj->keys[i], key) == 0)
			return obj->items[i];
	return NULL;
}

/* Typed accessors: return 0 on success, -1 on absence/wrong type. */
static int jm_int(const struct jm_node *obj, const char *key, long *out)
{
	const struct jm_node *n = jm_get(obj, key);

	if (!n)
		return -1;
	if (n->type == JM_NUM) {
		*out = (long)n->num;
		return 0;
	}
	if (n->type == JM_BOOL) {
		*out = n->boolean;
		return 0;
	}
	return -1;
}

static int jm_str(const struct jm_node *obj, const char *key,
		  const char **out)
{
	const struct jm_node *n = jm_get(obj, key);

	if (!n || n->type != JM_STR)
		return -1;
	*out = n->str;
	return 0;
}