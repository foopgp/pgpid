/* The entity identifier carried by a PGP uid.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * The PGP ID format puts the eid in a uid of its own, and only there:
 *
 *   UID:urn:eid:u4D9SrwuxesuMU90PM8xypxQe_48.78_002.19
 *
 * An eid written anywhere else is no eid. The former shape, the eid in the
 * comment of a uid with an address (piseb <piseb@mailo.com> (udid4=…)), is
 * read by pgpid_eid_of_legacy_uid() alone, for the migration that mints the
 * uid above (uidedit.c), rendered the same way so that a certificate does not
 * change identity the day it is upgraded.
 *
 * ⚠ The patterns below are a port of BL_PGPID_*_REGEX in bl-pgpid, character
 * for character. They are the one thing duplicated between the shell libraries
 * and this program; when one moves, the other must. Whichever of the two ends
 * up owning the definition, it will not be two copies for long.
 */
#include "pgpid.h"
#include <stdio.h>

#include <regex.h>
#include <stdlib.h>
#include <string.h>

/* From bl-pgpid, lines 93-107. */
#define CO_RE   "e[_-][0-9]{2}\\.[0-9]{2}[_-][01][0-9]{2}\\.[0-9]{2}"
#define U4H_RE  "[a-zA-Z0-9_-]{22}"
#define TIME_RE "[01-][0-9]{11}\\.[0-9]{3}"
#define U4_RE   U4H_RE CO_RE
#define U5_RE   TIME_RE CO_RE

/* The uid of the PGP ID format: UID:urn:eid:u4…/u5…, nothing else. */
#define STANDARD_RE "^UID:urn:eid:(u4" U4_RE "|u5" U5_RE ")$"
/* The former shape: udid4=…/u5:… anywhere, the digit and body captured
 * apart because the rendering glues "u" to them without the separator. */
#define DEPRECATED_RE "u(did)?(4|5)([=:]|\\.x3a)(" U4_RE "|" U5_RE ")"

static regex_t re_standard, re_deprecated;
static bool compiled = false;

static bool compile_once(void)
{
    if (compiled)
        return true;
    if (regcomp(&re_standard, STANDARD_RE, REG_EXTENDED) != 0)
        return false;
    if (regcomp(&re_deprecated, DEPRECATED_RE, REG_EXTENDED) != 0) {
        regfree(&re_standard);
        return false;
    }
    compiled = true;
    return true;
}

static char *dup_range(const char *s, regoff_t start, regoff_t end)
{
    size_t n = (size_t)(end - start);
    char *out = malloc(n + 1);
    if (!out)
        return NULL;
    memcpy(out, s + start, n);
    out[n] = '\0';
    return out;
}

char *pgpid_eid_of_uid(const char *uid)
{
    regmatch_t m[2];

    if (!uid || !compile_once())
        return NULL;
    if (regexec(&re_standard, uid, 2, m, 0) == 0)
        return dup_range(uid, m[1].rm_so, m[1].rm_eo);
    return NULL;
}

char *pgpid_eid_of_legacy_uid(const char *uid)
{
    regmatch_t m[5];

    if (!uid || !compile_once())
        return NULL;
    if (regexec(&re_deprecated, uid, 5, m, 0) == 0) {
        char digit = uid[m[2].rm_so];
        char *body = dup_range(uid, m[4].rm_so, m[4].rm_eo);
        if (!body)
            return NULL;
        size_t n = strlen(body) + 3;
        char *out = malloc(n);
        if (!out) {
            free(body);
            return NULL;
        }
        snprintf(out, n, "u%c%s", digit, body);
        free(body);
        return out;
    }
    return NULL;
}

/**
 * Does an identifier written bare start here?
 *
 * `u4` then twenty-two characters of the identifier alphabet, or `u5` then a
 * timestamp of sixteen; either followed by the fourteen that say where. The
 * card's "Login data" field holds one exactly so, with nothing around it.
 */
bool pgpid_eid_body_is_sound(const char *at)
{
    static const char ALPHABET[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (at[0] != 'u' || (at[1] != '4' && at[1] != '5'))
        return false;
    const char *p = at + 2;

    if (at[1] == '4') {
        for (unsigned i = 0; i < 22; i++, p++)
            if (!*p || !strchr(ALPHABET, *p))
                return false;
    } else {
        /* Twelve digits, a dot, three digits: an instant to the millisecond. */
        for (unsigned i = 0; i < 12; i++, p++)
            if (*p < '0' || *p > '9')
                return false;
        if (*p++ != '.')
            return false;
        for (unsigned i = 0; i < 3; i++, p++)
            if (*p < '0' || *p > '9')
                return false;
    }

    /* Then where: 'e', a sign, two digits, a dot, two digits, a sign, three
     * digits, a dot, two digits. */
    static const char SHAPE[] = "eSDD.DDSDDD.DD";
    for (const char *s = SHAPE; *s; s++, p++) {
        if (!*p)
            return false;
        if (*s == 'e' && *p != 'e')
            return false;
        if (*s == 'S' && *p != '_' && *p != '-')
            return false;
        if (*s == 'D' && (*p < '0' || *p > '9'))
            return false;
        if (*s == '.' && *p != '.')
            return false;
    }
    return true;
}

/**
 * Accept an identifier however it was written.
 *
 * Glued to its tag, which is what we write; behind the former separator,
 * which older cards and stickers show; or bare, which is how a value read
 * aloud off a card or copied from a sticker arrives; or the whole
 * UID:urn:eid: uid. This is what a person types, not a certificate's uid:
 * only a UID:urn:eid: uid is matched against it. Bare is tried as a u4 then
 * as a u5 — the two shapes cannot be mistaken for one another.
 */
bool pgpid_eid_of_input(const char *a, char *out, size_t max)
{
    /* The whole uid, as it is copied from a listing. */
    if (!strncmp(a, "UID:urn:eid:", 12))
        a += 12;
    /* Longer than the longest eid: not one, and not worth glueing tags onto. */
    if (strlen(a) > 48)
        return false;
    if (pgpid_eid_body_is_sound(a)) {
        snprintf(out, max, "%s", a);
        return true;
    }
    char glued[64];
    /* u4=…, u4:…, udid4=… and their u5 counterparts. */
    if (a[0] == 'u') {
        const char *p = a + 1;
        if (!strncmp(p, "did", 3))
            p += 3;
        if ((*p == '4' || *p == '5') && (p[1] == '=' || p[1] == ':')) {
            snprintf(glued, sizeof glued, "u%c%s", *p, p + 2);
            if (pgpid_eid_body_is_sound(glued)) {
                snprintf(out, max, "%s", glued);
                return true;
            }
        }
    }
    for (char digit = '4'; digit <= '5'; digit++) {
        snprintf(glued, sizeof glued, "u%c%s", digit, a);
        if (pgpid_eid_body_is_sound(glued)) {
            snprintf(out, max, "%s", glued);
            return true;
        }
    }
    return false;
}

/*
 * The identifier a certificate carries, and how many distinct ones it claims.
 *
 * Two identifiers on one certificate is not more information than one: it is a
 * certificate saying two things about whose it is. The caller reads that as
 * broken.
 *
 * `standing_only` is the difference between the two questions one can ask. It
 * asks what the certificate asserts *today*, so a revoked uid carrying an old
 * identifier must not count — otherwise replacing one's identifier would make
 * the certificate read as broken ever after. Without it every uid is read
 * whatever its validity, which is what the shell's `get` has always answered.
 *
 * Caller frees.
 */
char *pgpid_eid_of_key(const struct pgpid_key *key, unsigned *count, bool standing_only)
{
    char *found = NULL;
    *count = 0;
    for (size_t i = 0; i < key->nuid; i++) {
        const struct pgpid_keyuid *u = &key->uid[i];
        if (standing_only && (u->revoked || u->invalid))
            continue;
        char *eid = pgpid_eid_of_uid(u->text);
        if (!eid)
            continue;
        if (!found) {
            found = eid;
            *count = 1;
        } else {
            if (strcmp(found, eid))
                (*count)++;
            free(eid);
        }
    }
    return found;
}
