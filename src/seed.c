/* Version 7 of the secret sheets: the secrets on paper, not the whole key.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * draft-foopgp-secret-sheets-01, sections 6.7 and 9. A seed record holds the
 * secret part of each key as its packet holds it, and the public fields that
 * cannot be computed from it. Writing one is packet surgery and nothing else.
 * Reading one, the certificate is looked for -- the keyring, the keyserver
 * the record names, the address's Web Key Directory, the keyservers given --
 * and the secrets slotted back into it, which is packet surgery again. Only
 * when no certificate turns up does the key have to be rebuilt: the public
 * keys computed from the secrets, the User IDs and subkeys signed anew. That
 * is the one place this program does cryptography itself, with libgcrypt,
 * the library gpg is built on: gpg will not import a key that carries no
 * self-signature, so it cannot be asked to make them.
 */
#include "pgpid.h"

#include <gcrypt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#define SEED_FORMAT    1
#define SEED_KEYSERVER 0x01
#define SEED_MAX_KEYS  16
#define SEED_MAX_UIDS  16

/* ------------------------------------------------------------ octets */

struct buf {
    unsigned char *p;
    size_t n, cap;
    bool bad;
};

static void put(struct buf *b, const void *d, size_t n)
{
    if (b->bad)
        return;
    if (b->n + n > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < b->n + n)
            cap *= 2;
        unsigned char *p = malloc(cap);
        if (!p) {
            b->bad = true;
            return;
        }
        if (b->p) {
            memcpy(p, b->p, b->n);
            explicit_bzero(b->p, b->cap);
            free(b->p);
        }
        b->p = p;
        b->cap = cap;
    }
    if (n)
        memcpy(b->p + b->n, d, n);
    b->n += n;
}

static void put8(struct buf *b, unsigned v)
{
    unsigned char c = (unsigned char)v;
    put(b, &c, 1);
}

static void put16(struct buf *b, size_t v)
{
    unsigned char c[2] = { (unsigned char)(v >> 8), (unsigned char)v };
    put(b, c, 2);
}

static void put32(struct buf *b, uint32_t v)
{
    unsigned char c[4] = { (unsigned char)(v >> 24), (unsigned char)(v >> 16),
                           (unsigned char)(v >> 8), (unsigned char)v };
    put(b, c, 4);
}

static void wipe(struct buf *b)
{
    if (b->p) {
        explicit_bzero(b->p, b->cap);
        free(b->p);
    }
    memset(b, 0, sizeof *b);
}

static uint32_t get32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static bool read_file(const char *path, struct buf *out)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return false;
    unsigned char chunk[4096];
    ssize_t r;
    while ((r = read(fd, chunk, sizeof chunk)) > 0)
        put(out, chunk, (size_t)r);
    explicit_bzero(chunk, sizeof chunk);
    close(fd);
    return r == 0 && !out->bad;
}

static bool write_file(const char *path, const unsigned char *p, size_t n)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return false;
    bool ok = write(fd, p, n) == (ssize_t)n;
    return close(fd) == 0 && ok;
}

static void header(struct buf *b, unsigned tag, size_t len)
{
    put8(b, 0xC0 | tag);
    if (len < 192) {
        put8(b, (unsigned)len);
    } else if (len < 8384) {
        put8(b, (unsigned)(((len - 192) >> 8) + 192));
        put8(b, (unsigned)((len - 192) & 0xFF));
    } else {
        put8(b, 0xFF);
        put32(b, (uint32_t)len);
    }
}

static void packet(struct buf *b, unsigned tag, const unsigned char *body, size_t len)
{
    header(b, tag, len);
    put(b, body, len);
}

static void crypto_init(void)
{
    static bool done;
    if (done)
        return;
    gcry_check_version(NULL);
    gcry_control(GCRYCTL_DISABLE_SECMEM_WARN);
    gcry_control(GCRYCTL_INIT_SECMEM, 65536, 0);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
    done = true;
}

/* ------------------------------------------- public key packet bodies */

/* Where an MPI starting at AT ends, or 0 when it runs past N. */
static size_t mpi_end(const unsigned char *m, size_t n, size_t at)
{
    if (at + 2 > n)
        return 0;
    size_t bits = ((size_t)m[at] << 8) | m[at + 1];
    size_t end = at + 2 + (bits + 7) / 8;
    return end <= n ? end : 0;
}

static size_t native_length(unsigned algo)
{
    switch (algo) {
    case 25: return 32;     /* X25519 */
    case 26: return 56;     /* X448 */
    case 27: return 32;     /* Ed25519 */
    case 28: return 57;     /* Ed448 */
    default: return 0;
    }
}

/* How long the public part of a key packet body is -- what a secret key
 * packet holds before its secret part. 0 for what is not read here. */
static size_t public_length(const unsigned char *b, size_t n)
{
    if (n < 6)
        return 0;
    unsigned version = b[0], algo = b[5];
    if (version == 6) {
        if (n < 10)
            return 0;
        size_t len = get32(b + 6);
        return 10 + len <= n ? 10 + len : 0;
    }
    if (version != 4)
        return 0;
    size_t at = 6, oid;
    switch (algo) {
    case 1: case 2: case 3:
        at = mpi_end(b, n, at);
        return at ? mpi_end(b, n, at) : 0;
    case 16:
        at = mpi_end(b, n, at);
        at = at ? mpi_end(b, n, at) : 0;
        return at ? mpi_end(b, n, at) : 0;
    case 17:
        for (int i = 0; i < 4 && at; i++)
            at = mpi_end(b, n, at);
        return at;
    case 18:
        oid = b[at];
        at = mpi_end(b, n, at + 1 + oid);
        if (!at || at >= n)
            return 0;
        return at + 1 + b[at] <= n ? at + 1 + b[at] : 0;
    case 19: case 22:
        if (at >= n)
            return 0;
        return mpi_end(b, n, at + 1 + b[at]);
    default:
        if (native_length(algo))
            return 6 + native_length(algo) <= n ? 6 + native_length(algo) : 0;
        return 0;
    }
}

/* The template: the body less what the secret determines (section 6.7.2). */
static bool strip(const unsigned char *b, size_t n, struct buf *t)
{
    if (n < 6 || (b[0] != 4 && b[0] != 6))
        return false;
    unsigned algo = b[5];
    const unsigned char *m = b + (b[0] == 6 ? 10 : 6);
    size_t mn = b[0] == 6 ? get32(b + 6) : n - 6, end, o;
    if ((size_t)(m - b) + mn > n)
        return false;
    put(t, b, 6);
    switch (algo) {
    case 1: case 2: case 3:
        end = mpi_end(m, mn, 0);
        if (!end)
            return false;
        put(t, m + end, mn - end);
        break;
    case 18: case 19: case 22:
        o = 1 + (size_t)m[0];
        end = mpi_end(m, mn, o);
        if (!end)
            return false;
        put(t, m, o);
        put(t, m + end, mn - end);
        break;
    case 25: case 26: case 27: case 28:
    case 30: case 31: case 32: case 33: case 34: case 35: case 36:
        break;
    default:
        put(t, m, mn);
    }
    return !t->bad;
}

/* A body from a template and the field the secret gives. */
static bool fill(const unsigned char *t, size_t n, const unsigned char *field, size_t fn,
                 struct buf *body)
{
    if (n < 6)
        return false;
    unsigned algo = t[5];
    struct buf m = { 0 };
    size_t o;
    switch (algo) {
    case 1: case 2: case 3:
        put(&m, field, fn);
        put(&m, t + 6, n - 6);
        break;
    case 18: case 19: case 22:
        if (n < 7)
            return false;
        o = 1 + (size_t)t[6];
        if (6 + o > n)
            return false;
        put(&m, t + 6, o);
        put(&m, field, fn);
        put(&m, t + 6 + o, n - 6 - o);
        break;
    case 25: case 26: case 27: case 28:
        put(&m, field, fn);
        break;
    default:
        return false;
    }
    put(body, t, 6);
    if (t[0] == 6)
        put32(body, (uint32_t)m.n);
    put(body, m.p, m.n);
    wipe(&m);
    return !body->bad;
}

static size_t fingerprint(const unsigned char *body, size_t n, unsigned char out[32])
{
    crypto_init();
    if (body[0] == 6) {
        gcry_md_hd_t h;
        gcry_md_open(&h, GCRY_MD_SHA256, 0);
        unsigned char head[5] = { 0x9B, (unsigned char)(n >> 24), (unsigned char)(n >> 16),
                                  (unsigned char)(n >> 8), (unsigned char)n };
        gcry_md_write(h, head, 5);
        gcry_md_write(h, body, n);
        memcpy(out, gcry_md_read(h, 0), 32);
        gcry_md_close(h);
        return 32;
    }
    gcry_md_hd_t h;
    gcry_md_open(&h, GCRY_MD_SHA1, 0);
    unsigned char head[3] = { 0x99, (unsigned char)(n >> 8), (unsigned char)n };
    gcry_md_write(h, head, 3);
    gcry_md_write(h, body, n);
    memcpy(out, gcry_md_read(h, 0), 20);
    gcry_md_close(h);
    return 20;
}

/* The first four octets of a key's Key ID. */
static void id_tag(const unsigned char *body, size_t n, unsigned char tag[4])
{
    unsigned char f[32];
    size_t fn = fingerprint(body, n, f);
    memcpy(tag, body[0] == 6 ? f : f + fn - 8, 4);
}

/* -------------------------------------------------------------- record */

struct seed_key {
    unsigned flags;
    uint32_t expiration;
    unsigned char tag[4];
    const unsigned char *tmpl, *secret;
    size_t ntmpl, nsecret;
};

struct seed_record {
    unsigned version;
    unsigned char fpr[32];
    size_t nfpr;
    char keyserver[256];
    size_t nkeys, nuids;
    struct seed_key key[SEED_MAX_KEYS];
    const unsigned char *uid[SEED_MAX_UIDS];
    size_t uidlen[SEED_MAX_UIDS];
};

static bool record_parse(const unsigned char *p, size_t n, struct seed_record *r)
{
    const unsigned char *end = p + n;
#define NEED(k) do { if ((size_t)(end - p) < (size_t)(k)) return false; } while (0)
    memset(r, 0, sizeof *r);
    NEED(3);
    if (*p++ != SEED_FORMAT)
        return false;
    unsigned flags = *p++;
    if (flags & ~SEED_KEYSERVER)
        return false;
    r->version = *p++;
    r->nfpr = r->version == 4 ? 20 : r->version == 6 ? 32 : 0;
    if (!r->nfpr)
        return false;
    NEED(r->nfpr);
    memcpy(r->fpr, p, r->nfpr);
    p += r->nfpr;
    if (flags & SEED_KEYSERVER) {
        NEED(1);
        size_t l = *p++;
        NEED(l);
        memcpy(r->keyserver, p, l);
        r->keyserver[l] = '\0';
        p += l;
    }
    NEED(1);
    r->nkeys = *p++;
    if (r->nkeys < 1 || r->nkeys > SEED_MAX_KEYS)
        return false;
    for (size_t i = 0; i < r->nkeys; i++) {
        struct seed_key *k = &r->key[i];
        NEED(5);
        k->flags = *p++;
        k->expiration = get32(p);
        p += 4;
        if (i) {
            NEED(4);
            memcpy(k->tag, p, 4);
            p += 4;
        }
        NEED(2);
        k->ntmpl = ((size_t)p[0] << 8) | p[1];
        p += 2;
        NEED(k->ntmpl);
        k->tmpl = p;
        p += k->ntmpl;
        NEED(2);
        k->nsecret = ((size_t)p[0] << 8) | p[1];
        p += 2;
        NEED(k->nsecret);
        k->secret = p;
        p += k->nsecret;
        if (k->ntmpl < 6 || k->nsecret < 1)
            return false;
    }
    NEED(1);
    r->nuids = *p++;
    if (r->nuids < 1 || r->nuids > SEED_MAX_UIDS)
        return false;
    for (size_t i = 0; i < r->nuids; i++) {
        NEED(2);
        r->uidlen[i] = ((size_t)p[0] << 8) | p[1];
        p += 2;
        NEED(r->uidlen[i]);
        r->uid[i] = p;
        p += r->uidlen[i];
    }
#undef NEED
    return p == end;
}

/* ------------------------------------------------------------- writing */

/* What the most recent self-signature of an object says. */
struct selfsig {
    unsigned long created;
    unsigned flags;
    uint32_t expiration;
    bool primary_uid, seen;
};

static void read_selfsig(const struct pgpid_packet *pkt, struct selfsig *s)
{
    unsigned type;
    unsigned long created;
    const char *issuer;
    if (!pgpid_signature_read(pkt, &type, &created, &issuer))
        return;
    if (!((type >= 0x10 && type <= 0x13) || type == 0x18 || type == 0x1F))
        return;
    if (s->seen && created < s->created)
        return;
    const unsigned char *d;
    size_t l;
    s->seen = true;
    s->created = created;
    s->flags = pgpid_signature_subpacket(pkt, 27, &d, &l) && l ? d[0] : 0;
    s->expiration = pgpid_signature_subpacket(pkt, 9, &d, &l) && l >= 4 ? get32(d) : 0;
    s->primary_uid = pgpid_signature_subpacket(pkt, 25, &d, &l) && l && d[0];
}

int pgpid_seed_write(const char *tsk_path, const char *out_path, const char *keyserver)
{
    struct buf in = { 0 }, out = { 0 };
    int rc = PGPID_FAIL;
    if (!read_file(tsk_path, &in))
        goto end;

    struct {
        const unsigned char *body;
        size_t len, publen;
        struct selfsig sig;
    } keys[SEED_MAX_KEYS];
    struct {
        const unsigned char *text;
        size_t len;
        struct selfsig sig;
    } uids[SEED_MAX_UIDS];
    size_t nkeys = 0, nuids = 0;
    struct selfsig primary_direct = { 0 };
    int current = -1;                   /* 0: a key, 1: a uid, -1: neither */
    bool skip = false;                  /* an object not printed: its signatures too */

    const unsigned char *p = in.p, *end = in.p + in.n;
    struct pgpid_packet pkt;
    while (pgpid_packet_next(p, end, &pkt)) {
        p = pkt.next;
        if (pkt.tag == 5 || pkt.tag == 7) {
            if ((pkt.tag == 5) != (nkeys == 0))
                goto end;
            size_t publen = public_length(pkt.body, pkt.len);
            if (!publen || publen >= pkt.len)
                goto end;
            unsigned usage = pkt.body[publen];
            /* A stub -- gpg's mark for a key already on a card -- has no
             * secret to print. */
            bool stub = (usage == 254 || usage == 255) && publen + 4 < pkt.len
                        && pkt.body[publen + 2] == 101;
            if (usage == 253) {
                pgpid_error(_("Error: A secret key protected with AEAD cannot go on a "
                            "version 7 sheet."));
                goto end;
            }
            if (stub) {
                if (pkt.tag == 5) {
                    pgpid_error(_("Error: The primary secret key is not here (on a card?)."));
                    goto end;
                }
                skip = true;
                current = -1;
                continue;
            }
            if (nkeys == SEED_MAX_KEYS)
                goto end;
            keys[nkeys].body = pkt.body;
            keys[nkeys].len = pkt.len;
            keys[nkeys].publen = publen;
            memset(&keys[nkeys].sig, 0, sizeof keys[nkeys].sig);
            nkeys++;
            current = 0;
            skip = false;
        } else if (pkt.tag == 13) {
            if (nuids == SEED_MAX_UIDS)
                goto end;
            uids[nuids].text = pkt.body;
            uids[nuids].len = pkt.len;
            memset(&uids[nuids].sig, 0, sizeof uids[nuids].sig);
            nuids++;
            current = 1;
            skip = false;
        } else if (pkt.tag == 17) {
            current = -1;               /* a User Attribute: never printed */
        } else if (pkt.tag == 2 && !skip) {
            if (current == 1)
                read_selfsig(&pkt, &uids[nuids - 1].sig);
            else if (current == 0 && nkeys == 1)
                read_selfsig(&pkt, &primary_direct);
            else if (current == 0)
                read_selfsig(&pkt, &keys[nkeys - 1].sig);
        }
    }
    if (!nkeys || !nuids)
        goto end;

    /* The primary key's flags and expiration: from the primary User ID's
     * self-signature, as gpg reads them, or the newest one, or a direct-key
     * signature. */
    size_t first = 0;
    for (size_t i = 0; i < nuids; i++)
        if (uids[i].sig.primary_uid && (!uids[first].sig.primary_uid
                                        || uids[i].sig.created > uids[first].sig.created))
            first = i;
    keys[0].sig = uids[first].sig.seen ? uids[first].sig : primary_direct;

    unsigned char fpr[32];
    size_t nfpr = fingerprint(keys[0].body, keys[0].publen, fpr);
    put8(&out, SEED_FORMAT);
    size_t ks = keyserver ? strlen(keyserver) : 0;
    put8(&out, ks && ks < 256 ? SEED_KEYSERVER : 0);
    put8(&out, keys[0].body[0]);
    put(&out, fpr, nfpr);
    if (ks && ks < 256) {
        put8(&out, (unsigned)ks);
        put(&out, keyserver, ks);
    }
    put8(&out, (unsigned)nkeys);
    for (size_t i = 0; i < nkeys; i++) {
        struct buf t = { 0 };
        if (!strip(keys[i].body, keys[i].publen, &t)) {
            wipe(&t);
            goto end;
        }
        put8(&out, keys[i].sig.flags);
        put32(&out, keys[i].sig.expiration);
        if (i) {
            unsigned char tag[4];
            id_tag(keys[i].body, keys[i].publen, tag);
            put(&out, tag, 4);
        }
        put16(&out, t.n);
        put(&out, t.p, t.n);
        put16(&out, keys[i].len - keys[i].publen);
        put(&out, keys[i].body + keys[i].publen, keys[i].len - keys[i].publen);
        wipe(&t);
    }
    put8(&out, (unsigned)nuids);
    put16(&out, uids[first].len);
    put(&out, uids[first].text, uids[first].len);
    for (size_t i = 0; i < nuids; i++)
        if (i != first) {
            put16(&out, uids[i].len);
            put(&out, uids[i].text, uids[i].len);
        }
    if (!out.bad && write_file(out_path, out.p, out.n))
        rc = PGPID_OK;
end:
    wipe(&in);
    wipe(&out);
    return rc;
}

/* ------------------------------------------- from a found certificate */

/* Section 9.1: the record's secrets slotted into CERT. False when CERT is
 * not the record's certificate, or misses one of its keys. */
static bool splice_into(const struct seed_record *r, const unsigned char *cert, size_t n,
                   struct buf *tsk)
{
    const unsigned char *p = cert, *end = cert + n;
    struct pgpid_packet pkt;
    bool inside = false, matched[SEED_MAX_KEYS] = { false };
    while (pgpid_packet_next(p, end, &pkt)) {
        p = pkt.next;
        if (pkt.tag == 6) {
            if (inside)
                break;                  /* the next certificate of the answer */
            unsigned char f[32];
            if (fingerprint(pkt.body, pkt.len, f) != r->nfpr || memcmp(f, r->fpr, r->nfpr))
                continue;
            inside = true;
            matched[0] = true;
            header(tsk, 5, pkt.len + r->key[0].nsecret);
            put(tsk, pkt.body, pkt.len);
            put(tsk, r->key[0].secret, r->key[0].nsecret);
            continue;
        }
        if (!inside)
            continue;
        if (pkt.tag == 14) {
            unsigned char tag[4];
            id_tag(pkt.body, pkt.len, tag);
            struct buf t = { 0 };
            bool stripped = strip(pkt.body, pkt.len, &t);
            size_t k = 1;
            for (; k < r->nkeys; k++)
                if (!matched[k] && !memcmp(r->key[k].tag, tag, 4) && stripped
                    && t.n == r->key[k].ntmpl && !memcmp(t.p, r->key[k].tmpl, t.n))
                    break;
            wipe(&t);
            if (k < r->nkeys) {
                matched[k] = true;
                header(tsk, 7, pkt.len + r->key[k].nsecret);
                put(tsk, pkt.body, pkt.len);
                put(tsk, r->key[k].secret, r->key[k].nsecret);
                continue;
            }
        }
        packet(tsk, pkt.tag, pkt.body, pkt.len);
    }
    if (!inside)
        return false;
    for (size_t k = 0; k < r->nkeys; k++)
        if (!matched[k]) {
            pgpid_error(_("Error: The certificate found lacks a key of the sheets."));
            return false;
        }
    return !tsk->bad;
}

/* ------------------------------------------------------------ rebuilt */

static const char *curve_name(const unsigned char *oid, size_t n)
{
    static const struct { unsigned char der[10]; size_t n; const char *name; } curves[] = {
        { { 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01 }, 9, "Ed25519" },
        { { 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01 }, 10, "Curve25519" },
        { { 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 }, 8, "NIST P-256" },
        { { 0x2B, 0x81, 0x04, 0x00, 0x22 }, 5, "NIST P-384" },
        { { 0x2B, 0x81, 0x04, 0x00, 0x23 }, 5, "NIST P-521" },
        { { 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07 }, 9, "brainpoolP256r1" },
        { { 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B }, 9, "brainpoolP384r1" },
        { { 0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D }, 9, "brainpoolP512r1" },
    };
    for (size_t i = 0; i < sizeof curves / sizeof *curves; i++)
        if (curves[i].n == n && !memcmp(curves[i].der, oid, n))
            return curves[i].name;
    return NULL;
}

/* A key unlocked: its algorithm, its curve, and its secret numbers. */
struct unlocked {
    unsigned algo;
    const char *curve;
    gcry_mpi_t mpi[4];                  /* RSA d p q u; ECC d */
    size_t nmpi;
};

static void unlocked_free(struct unlocked *u)
{
    for (size_t i = 0; i < u->nmpi; i++)
        gcry_mpi_release(u->mpi[i]);
    memset(u, 0, sizeof *u);
}

/* The secret numbers out of a v4 secret part, protected (S2K usage 254, an
 * iterated and salted S2K) or not. 1 on a wrong passphrase, -1 when this is
 * not read here, 0 on success. */
static int unlock(const unsigned char *tmpl, size_t ntmpl, const unsigned char *s, size_t n,
                  const char *passphrase, struct unlocked *u)
{
    memset(u, 0, sizeof *u);
    if (tmpl[0] != 4)
        return -1;
    u->algo = tmpl[5];
    size_t want;
    if (u->algo >= 1 && u->algo <= 3) {
        want = 4;
    } else if (u->algo == 18 || u->algo == 19 || u->algo == 22) {
        want = 1;
        if (ntmpl < 7 || 7 + (size_t)tmpl[6] > ntmpl)
            return -1;
        u->curve = curve_name(tmpl + 7, tmpl[6]);
        if (!u->curve)
            return -1;
    } else {
        return -1;
    }

    struct buf plain = { 0 };
    int rc = -1;
    const unsigned char *data;
    size_t ndata;
    if (s[0] == 0) {
        data = s + 1;
        ndata = n - 1;
    } else if (s[0] == 254 && n > 3) {
        unsigned cipher = s[1], hash = s[3];
        int calgo = cipher == 9 ? GCRY_CIPHER_AES256 : cipher == 8 ? GCRY_CIPHER_AES192
                  : cipher == 7 ? GCRY_CIPHER_AES128 : 0;
        int halgo = hash == 2 ? GCRY_MD_SHA1 : hash == 8 ? GCRY_MD_SHA256
                  : hash == 10 ? GCRY_MD_SHA512 : 0;
        if (!calgo || !halgo || s[2] != 3 || n < 4 + 8 + 1 + 16)
            return -1;
        const unsigned char *salt = s + 4;
        unsigned long count = (16UL + (s[12] & 15)) << ((s[12] >> 4) + 6);
        size_t keylen = gcry_cipher_get_algo_keylen(calgo), blk = gcry_cipher_get_algo_blklen(calgo);
        unsigned char key[32];
        if (!passphrase || gcry_kdf_derive(passphrase, strlen(passphrase), GCRY_KDF_ITERSALTED_S2K,
                                           halgo, salt, 8, count, keylen, key))
            return 1;
        const unsigned char *iv = s + 13, *enc = s + 13 + blk;
        if (13 + blk >= n)
            return -1;
        size_t nenc = n - 13 - blk;
        unsigned char *dec = gcry_malloc_secure(nenc);
        gcry_cipher_hd_t h;
        gcry_cipher_open(&h, calgo, GCRY_CIPHER_MODE_CFB, GCRY_CIPHER_SECURE);
        gcry_cipher_setkey(h, key, keylen);
        gcry_cipher_setiv(h, iv, blk);
        gcry_cipher_decrypt(h, dec, nenc, enc, nenc);
        gcry_cipher_close(h);
        explicit_bzero(key, sizeof key);
        unsigned char sha[20];
        if (nenc < 20) {
            gcry_free(dec);
            return -1;
        }
        gcry_md_hash_buffer(GCRY_MD_SHA1, sha, dec, nenc - 20);
        bool good = !memcmp(sha, dec + nenc - 20, 20);
        if (good)
            put(&plain, dec, nenc - 20);
        explicit_bzero(dec, nenc);
        gcry_free(dec);
        if (!good)
            return 1;
        data = plain.p;
        ndata = plain.n;
    } else {
        return -1;
    }

    size_t at = 0;
    for (size_t i = 0; i < want; i++) {
        size_t e = mpi_end(data, ndata, at);
        if (!e)
            goto end;
        size_t bytes = e - at - 2;
        if (gcry_mpi_scan(&u->mpi[i], GCRYMPI_FMT_USG, data + at + 2, bytes, NULL))
            goto end;
        u->nmpi++;
        at = e;
    }
    rc = 0;
end:
    wipe(&plain);
    if (rc)
        unlocked_free(u);
    return rc;
}

static void put_mpi(struct buf *b, gcry_mpi_t m)
{
    unsigned char *raw = NULL;
    size_t n = 0;
    gcry_mpi_aprint(GCRYMPI_FMT_USG, &raw, &n, m);
    size_t bits = gcry_mpi_get_nbits(m);
    put16(b, bits);
    put(b, raw, n);
    gcry_free(raw);
}

static void put_mpi_octets(struct buf *b, const unsigned char *p, size_t n)
{
    while (n > 1 && !*p) {
        p++;
        n--;
    }
    size_t bits = n * 8;
    for (unsigned c = p[0]; bits && !(c & 0x80); c <<= 1)
        bits--;
    put16(b, bits);
    put(b, p, n);
}

/* The secret scalar as a fixed-length big-endian string. */
static void fixed(gcry_mpi_t m, unsigned char *out, size_t size)
{
    size_t n = 0;
    memset(out, 0, size);
    gcry_mpi_print(GCRYMPI_FMT_USG, NULL, 0, &n, m);
    if (n > size)
        return;
    gcry_mpi_print(GCRYMPI_FMT_USG, out + size - n, n, NULL, m);
}

/* The field of section 6.7.2 that the secret gives: an MPI, as it goes in. */
static bool derive(const struct unlocked *u, struct buf *field)
{
    if (u->algo >= 1 && u->algo <= 3) {
        gcry_mpi_t nn = gcry_mpi_new(0);
        gcry_mpi_mul(nn, u->mpi[1], u->mpi[2]);
        put_mpi(field, nn);
        gcry_mpi_release(nn);
        return true;
    }
    unsigned char d[66], q[133];
    if (!strcmp(u->curve, "Curve25519")) {
        unsigned char k[32];
        fixed(u->mpi[0], d, 32);
        for (int i = 0; i < 32; i++)
            k[i] = d[31 - i];
        q[0] = 0x40;
        gpg_error_t e = gcry_ecc_mul_point(GCRY_ECC_CURVE25519, q + 1, k, NULL);
        explicit_bzero(k, sizeof k);
        explicit_bzero(d, sizeof d);
        if (e)
            return false;
        put_mpi_octets(field, q, 33);
        return true;
    }
    gcry_sexp_t key = NULL;
    gcry_ctx_t ctx = NULL;
    bool eddsa = !strcmp(u->curve, "Ed25519");
    if (eddsa) {
        fixed(u->mpi[0], d, 32);
        gcry_sexp_build(&key, NULL, "(private-key(ecc(curve Ed25519)(flags eddsa)(d %b)))", 32, d);
    } else {
        gcry_sexp_build(&key, NULL, "(private-key(ecc(curve %s)(d %M)))", u->curve, u->mpi[0]);
    }
    explicit_bzero(d, sizeof d);
    bool ok = false;
    if (key && !gcry_mpi_ec_new(&ctx, key, NULL)) {
        gcry_mpi_t point = gcry_mpi_ec_get_mpi(eddsa ? "q@eddsa" : "q", ctx, 1);
        if (point) {
            unsigned int nbits;
            const unsigned char *raw = gcry_mpi_get_opaque(point, &nbits);
            if (gcry_mpi_get_flag(point, GCRYMPI_FLAG_OPAQUE) && raw) {
                size_t n = (nbits + 7) / 8;
                if (eddsa && n == 32) {
                    q[0] = 0x40;
                    memcpy(q + 1, raw, 32);
                    put_mpi_octets(field, q, 33);
                } else {
                    put_mpi_octets(field, raw, n);
                }
            } else {
                if (eddsa) {
                    unsigned char a[32];
                    fixed(point, a, 32);
                    q[0] = 0x40;
                    memcpy(q + 1, a, 32);
                    put_mpi_octets(field, q, 33);
                } else {
                    put_mpi(field, point);
                }
            }
            ok = true;
            gcry_mpi_release(point);
        }
        gcry_ctx_release(ctx);
    }
    gcry_sexp_release(key);
    return ok && !field->bad;
}

/* The hash a key signs with: its curve's for ECDSA, SHA-512 otherwise. */
static int hash_for(const struct unlocked *u, unsigned *tag)
{
    if (u->curve && !strcmp(u->curve, "NIST P-256")) {
        *tag = 8;
        return GCRY_MD_SHA256;
    }
    if (u->curve && !strcmp(u->curve, "NIST P-384")) {
        *tag = 9;
        return GCRY_MD_SHA384;
    }
    *tag = 10;
    return GCRY_MD_SHA512;
}

/* One v4 signature made by KEY (public BODY), over what HASHED-IN has fed. */
static bool sign(const struct unlocked *u, const unsigned char *body, size_t nbody,
                 unsigned type, const struct buf *subpackets, const unsigned char *to_hash,
                 size_t nhash, struct buf *sig)
{
    unsigned htag;
    int halgo = hash_for(u, &htag);
    unsigned char f[32];
    size_t nf = fingerprint(body, nbody, f);

    struct buf head = { 0 };
    put8(&head, 4);
    put8(&head, type);
    put8(&head, u->algo);
    put8(&head, htag);
    put16(&head, subpackets->n);
    put(&head, subpackets->p, subpackets->n);

    gcry_md_hd_t h;
    gcry_md_open(&h, halgo, 0);
    gcry_md_write(h, to_hash, nhash);
    gcry_md_write(h, head.p, head.n);
    unsigned char trailer[6] = { 4, 0xFF };
    trailer[2] = (unsigned char)(head.n >> 24);
    trailer[3] = (unsigned char)(head.n >> 16);
    trailer[4] = (unsigned char)(head.n >> 8);
    trailer[5] = (unsigned char)head.n;
    gcry_md_write(h, trailer, 6);
    size_t dlen = gcry_md_get_algo_dlen(halgo);
    unsigned char digest[64];
    memcpy(digest, gcry_md_read(h, 0), dlen);
    gcry_md_close(h);

    gcry_sexp_t key = NULL, data = NULL, out = NULL;
    const char *hname = gcry_md_algo_name(halgo);
    if (u->algo >= 1 && u->algo <= 3) {
        gcry_mpi_t n = gcry_mpi_new(0), e = NULL, uu = gcry_mpi_new(0);
        gcry_mpi_mul(n, u->mpi[1], u->mpi[2]);
        /* e from the public body: the second MPI. */
        size_t end1 = mpi_end(body, nbody, 6), end2 = end1 ? mpi_end(body, nbody, end1) : 0;
        if (end2)
            gcry_mpi_scan(&e, GCRYMPI_FMT_USG, body + end1 + 2, end2 - end1 - 2, NULL);
        /* libgcrypt wants p < q and u = p^-1 mod q, as OpenPGP stores them. */
        gcry_mpi_invm(uu, u->mpi[1], u->mpi[2]);
        gcry_sexp_build(&key, NULL, "(private-key(rsa(n %m)(e %m)(d %m)(p %m)(q %m)(u %m)))",
                        n, e, u->mpi[0], u->mpi[1], u->mpi[2], uu);
        gcry_sexp_build(&data, NULL, "(data(flags pkcs1)(hash %s %b))", hname, (int)dlen, digest);
        gcry_mpi_release(n);
        gcry_mpi_release(e);
        gcry_mpi_release(uu);
    } else if (!strcmp(u->curve, "Ed25519")) {
        unsigned char d[32];
        fixed(u->mpi[0], d, 32);
        gcry_sexp_build(&key, NULL, "(private-key(ecc(curve Ed25519)(flags eddsa)(d %b)))", 32, d);
        explicit_bzero(d, sizeof d);
        /* PureEdDSA over the digest, as OpenPGP signs with EdDSA: sha512 is
         * Ed25519's own hash, whatever the digest was made with. */
        gcry_sexp_build(&data, NULL, "(data(flags eddsa)(hash-algo sha512)(value %b))",
                        (int)dlen, digest);
    } else {
        gcry_sexp_build(&key, NULL, "(private-key(ecc(curve %s)(d %M)))", u->curve, u->mpi[0]);
        gcry_sexp_build(&data, NULL, "(data(flags raw)(value %b))", (int)dlen, digest);
    }
    bool ok = key && data && !gcry_pk_sign(&out, data, key);
    gcry_sexp_release(key);
    gcry_sexp_release(data);

    if (ok) {
        struct buf s = { 0 };
        put(&s, head.p, head.n);
        struct buf unhashed = { 0 };
        put8(&unhashed, 9);
        put8(&unhashed, 16);                         /* issuer key id */
        put(&unhashed, body[0] == 6 ? f : f + nf - 8, 8);
        put16(&s, unhashed.n);
        put(&s, unhashed.p, unhashed.n);
        wipe(&unhashed);
        put(&s, digest, 2);
        const char *names[2] = { "s", NULL };
        if (u->algo >= 1 && u->algo <= 3) {
            names[0] = "s";
        } else {
            names[0] = "r";
            names[1] = "s";
        }
        for (int i = 0; i < 2 && names[i]; i++) {
            gcry_sexp_t part = gcry_sexp_find_token(out, names[i], 0);
            size_t len = 0;
            const char *raw = part ? gcry_sexp_nth_data(part, 1, &len) : NULL;
            if (!raw) {
                ok = false;
            } else {
                put_mpi_octets(&s, (const unsigned char *)raw, len);
            }
            gcry_sexp_release(part);
        }
        if (ok)
            packet(sig, 2, s.p, s.n);
        wipe(&s);
    }
    gcry_sexp_release(out);
    wipe(&head);
    return ok && !sig->bad;
}

static void subpacket(struct buf *b, unsigned type, const void *d, size_t n)
{
    put8(b, (unsigned)(n + 1));
    put8(b, type);
    put(b, d, n);
}

static void sub_time(struct buf *b, uint32_t t)
{
    unsigned char c[4] = { (unsigned char)(t >> 24), (unsigned char)(t >> 16),
                           (unsigned char)(t >> 8), (unsigned char)t };
    subpacket(b, 2, c, 4);
}

static void sub_issuer(struct buf *b, const unsigned char *body, size_t n)
{
    unsigned char f[33];
    f[0] = body[0];
    size_t nf = fingerprint(body, n, f + 1);
    subpacket(b, 33, f, nf + 1);
}

static void sub_expiration(struct buf *b, uint32_t e)
{
    if (!e)
        return;
    unsigned char c[4] = { (unsigned char)(e >> 24), (unsigned char)(e >> 16),
                           (unsigned char)(e >> 8), (unsigned char)e };
    subpacket(b, 9, c, 4);
}

static void framed_key(struct buf *b, const unsigned char *body, size_t n)
{
    put8(b, 0x99);
    put16(b, n);
    put(b, body, n);
}

/* Section 9.2. 1 on a wrong or missing passphrase, PGPID_FAIL otherwise. */
static int rebuild(const struct seed_record *r, const char *passphrase, struct buf *tsk)
{
    crypto_init();
    struct unlocked u[SEED_MAX_KEYS];
    struct buf bodies[SEED_MAX_KEYS];
    memset(u, 0, sizeof u);
    memset(bodies, 0, sizeof bodies);
    int rc = PGPID_FAIL;

    for (size_t i = 0; i < r->nkeys; i++) {
        int got = unlock(r->key[i].tmpl, r->key[i].ntmpl, r->key[i].secret, r->key[i].nsecret,
                         passphrase, &u[i]);
        if (got == 1) {
            rc = 1;
            goto end;
        }
        if (got) {
            pgpid_error(_("Error: Key %zu of the sheets is of a kind this cannot rebuild "
                        "without its certificate."), i + 1);
            goto end;
        }
        struct buf field = { 0 };
        bool ok = derive(&u[i], &field) && fill(r->key[i].tmpl, r->key[i].ntmpl, field.p,
                                                  field.n, &bodies[i]);
        wipe(&field);
        if (!ok)
            goto end;
        if (!i) {
            unsigned char f[32];
            if (fingerprint(bodies[0].p, bodies[0].n, f) != r->nfpr || memcmp(f, r->fpr, r->nfpr)) {
                pgpid_error(_("Error: The key rebuilt is not the one the sheets name: "
                            "fragments of two printings, or a damaged sheet."));
                goto end;
            }
        } else {
            unsigned char tag[4];
            id_tag(bodies[i].p, bodies[i].n, tag);
            if (memcmp(tag, r->key[i].tag, 4)) {
                pgpid_error(_("Error: Subkey %zu rebuilt is not the one the sheets name."), i);
                goto end;
            }
        }
    }

    const unsigned char *pb = bodies[0].p;
    size_t pn = bodies[0].n;
    uint32_t created = get32(pb + 1);
    header(tsk, 5, pn + r->key[0].nsecret);
    put(tsk, pb, pn);
    put(tsk, r->key[0].secret, r->key[0].nsecret);
    for (size_t i = 0; i < r->nuids; i++) {
        packet(tsk, 13, r->uid[i], r->uidlen[i]);
        struct buf sub = { 0 }, hashed = { 0 };
        sub_time(&sub, created);
        sub_issuer(&sub, pb, pn);
        unsigned char flags = (unsigned char)r->key[0].flags;
        subpacket(&sub, 27, &flags, 1);
        sub_expiration(&sub, r->key[0].expiration);
        if (!i) {
            unsigned char one = 1;
            subpacket(&sub, 25, &one, 1);
        }
        static const unsigned char sym[] = { 9, 8, 7 }, hash[] = { 10, 9, 8, 11 },
                                   zip[] = { 2, 3, 1, 0 }, features[] = { 1 };
        subpacket(&sub, 11, sym, sizeof sym);
        subpacket(&sub, 21, hash, sizeof hash);
        subpacket(&sub, 22, zip, sizeof zip);
        subpacket(&sub, 30, features, sizeof features);
        framed_key(&hashed, pb, pn);
        put8(&hashed, 0xB4);
        put32(&hashed, (uint32_t)r->uidlen[i]);
        put(&hashed, r->uid[i], r->uidlen[i]);
        bool ok = sign(&u[0], pb, pn, 0x13, &sub, hashed.p, hashed.n, tsk);
        wipe(&sub);
        wipe(&hashed);
        if (!ok)
            goto end;
    }
    for (size_t i = 1; i < r->nkeys; i++) {
        const unsigned char *sb = bodies[i].p;
        size_t sn = bodies[i].n;
        uint32_t screated = get32(sb + 1);
        header(tsk, 7, sn + r->key[i].nsecret);
        put(tsk, sb, sn);
        put(tsk, r->key[i].secret, r->key[i].nsecret);

        struct buf hashed = { 0 }, sub = { 0 }, embedded = { 0 };
        framed_key(&hashed, pb, pn);
        framed_key(&hashed, sb, sn);
        sub_time(&sub, screated);
        sub_issuer(&sub, pb, pn);
        unsigned char flags = (unsigned char)r->key[i].flags;
        subpacket(&sub, 27, &flags, 1);
        sub_expiration(&sub, r->key[i].expiration);
        bool ok = true;
        if (r->key[i].flags & 0x02) {
            /* A signing subkey says it belongs, with a signature of its own. */
            struct buf back = { 0 };
            sub_time(&back, screated);
            sub_issuer(&back, sb, sn);
            ok = sign(&u[i], sb, sn, 0x19, &back, hashed.p, hashed.n, &embedded);
            wipe(&back);
            if (ok) {
                /* The packet without its header: the subpacket holds the body. */
                struct pgpid_packet e;
                ok = pgpid_packet_next(embedded.p, embedded.p + embedded.n, &e);
                if (ok) {
                    size_t len = e.len + 1;
                    if (len < 192) {
                        put8(&sub, (unsigned)len);
                    } else {
                        put8(&sub, (unsigned)(((len - 192) >> 8) + 192));
                        put8(&sub, (unsigned)((len - 192) & 0xFF));
                    }
                    put8(&sub, 32);
                    put(&sub, e.body, e.len);
                }
            }
        }
        ok = ok && sign(&u[0], pb, pn, 0x18, &sub, hashed.p, hashed.n, tsk);
        wipe(&hashed);
        wipe(&sub);
        wipe(&embedded);
        if (!ok)
            goto end;
    }
    rc = tsk->bad ? PGPID_FAIL : PGPID_OK;
end:
    for (size_t i = 0; i < SEED_MAX_KEYS; i++) {
        unlocked_free(&u[i]);
        wipe(&bodies[i]);
    }
    return rc;
}

/* An unprotected key of a spliced ring checked against its public key,
 * where this knows how: a sheet altered by hand could otherwise slip in a
 * secret that the checksum, recomputable by anybody, would not catch. */
static bool consistent(const unsigned char *tsk, size_t n)
{
    const unsigned char *p = tsk, *end = tsk + n;
    struct pgpid_packet pkt;
    while (pgpid_packet_next(p, end, &pkt)) {
        p = pkt.next;
        if (pkt.tag != 5 && pkt.tag != 7)
            continue;
        size_t publen = public_length(pkt.body, pkt.len);
        if (!publen || pkt.body[publen] != 0)
            continue;
        struct buf t = { 0 }, field = { 0 }, body = { 0 };
        struct unlocked u;
        bool checked = strip(pkt.body, publen, &t)
                       && !unlock(t.p, t.n, pkt.body + publen, pkt.len - publen, NULL, &u);
        bool same = true;
        if (checked) {
            same = derive(&u, &field) && fill(t.p, t.n, field.p, field.n, &body)
                   && body.n == publen && !memcmp(body.p, pkt.body, publen);
            unlocked_free(&u);
        }
        wipe(&t);
        wipe(&field);
        wipe(&body);
        if (!same)
            return false;
    }
    return true;
}

/* ------------------------------------------------------------ restore */

/* The certificate the keyring holds for FPR, into PATH; false when none. */
static bool exported(const char *fpr, const char *path, struct buf *cert)
{
    const char *exp[] = { "--batch", "--export", fpr, NULL };
    if (pgpid_run_engine_io(exp, NULL, path))
        return false;
    wipe(cert);
    return read_file(path, cert) && cert->n > 0;
}

int pgpid_seed_restore(const char *record_path, const char *tsk_path, const char *passphrase,
                       const char *keyservers, bool offline, char *where, size_t wmax)
{
    struct buf rec = { 0 }, cert = { 0 }, tsk = { 0 };
    struct seed_record r;
    int rc = PGPID_FAIL;
    *where = '\0';
    if (!read_file(record_path, &rec) || !record_parse(rec.p, rec.n, &r)) {
        pgpid_error(_("Error: What the fragments rebuild is no seed record: fragments of "
                    "two printings, most likely."));
        goto end;
    }
    crypto_init();
    char fpr[65];
    for (size_t i = 0; i < r.nfpr; i++)
        snprintf(fpr + 2 * i, 3, "%02X", r.fpr[i]);

    char certpath[700];
    snprintf(certpath, sizeof certpath, "%.600s.cert", tsk_path);
    bool found = exported(fpr, certpath, &cert) && splice_into(&r, cert.p, cert.n, &tsk);
    if (found)
        snprintf(where, wmax, "%s", _("the keyring"));
    if (!found && !offline) {
        /* The keyserver the sheets name, the address's Web Key Directory, then
         * the keyservers given. Each one that answers imports into the
         * keyring, which is where the key is going anyway. */
        char list[2048] = "";
        if (*r.keyserver)
            snprintf(list, sizeof list, "%s ", r.keyserver);
        if (keyservers)
            snprintf(list + strlen(list), sizeof list - strlen(list), "%s", keyservers);
        char *save = NULL, *first_server = list;
        bool asked_named = false;
        for (char *server = strtok_r(first_server, " ", &save); server && !found;
             server = strtok_r(NULL, " ", &save)) {
            if (asked_named && !strcmp(server, r.keyserver))
                continue;
            const char *recv[] = { "--batch", "--keyserver", server, "--recv-keys", fpr, NULL };
            pgpid_error(_("Notice: Asking %s for the certificate…"), server);
            if (!pgpid_run_engine(recv))
                found = exported(fpr, certpath, &cert) && splice_into(&r, cert.p, cert.n, &tsk);
            if (found)
                snprintf(where, wmax, "%s", server);
            if (*r.keyserver && !strcmp(server, r.keyserver)) {
                asked_named = true;
                /* After the named keyserver, the Web Key Directory. */
                for (size_t i = 0; i < r.nuids && !found; i++) {
                    const unsigned char *a = memchr(r.uid[i], '<', r.uidlen[i]);
                    const unsigned char *b = a ? memchr(a, '>', r.uidlen[i] - (size_t)(a - r.uid[i])) : NULL;
                    if (!a || !b || !memchr(a, '@', (size_t)(b - a)))
                        continue;
                    char email[256];
                    snprintf(email, sizeof email, "%.*s", (int)(b - a - 1), (const char *)a + 1);
                    const char *wkd[] = { "--batch", "--auto-key-locate", "clear,wkd",
                                          "--locate-external-keys", email, NULL };
                    pgpid_error(_("Notice: Asking the Web Key Directory of %s…"), email);
                    if (!pgpid_run_engine(wkd))
                        found = exported(fpr, certpath, &cert) && splice_into(&r, cert.p, cert.n, &tsk);
                    if (found)
                        snprintf(where, wmax, "WKD %s", strchr(email, '@') + 1);
                }
            }
        }
    }
    pgpid_shred_path(certpath);
    if (found && !consistent(tsk.p, tsk.n)) {
        pgpid_error(_("Error: A secret key of the sheets does not match its public key."));
        goto end;
    }
    if (!found) {
        wipe(&tsk);
        int built = rebuild(&r, passphrase, &tsk);
        if (built == 1) {
            rc = 2;
            goto end;
        }
        if (built)
            goto end;
        snprintf(where, wmax, "%s", _("the sheets alone"));
    }
    if (write_file(tsk_path, tsk.p, tsk.n))
        rc = PGPID_OK;
end:
    wipe(&rec);
    wipe(&cert);
    wipe(&tsk);
    return rc;
}

bool pgpid_seed_needs_passphrase(const char *record_path)
{
    struct buf rec = { 0 };
    struct seed_record r;
    bool protected_ = false;
    if (read_file(record_path, &rec) && record_parse(rec.p, rec.n, &r))
        for (size_t i = 0; i < r.nkeys; i++)
            if (r.key[i].secret[0])
                protected_ = true;
    wipe(&rec);
    return protected_;
}
