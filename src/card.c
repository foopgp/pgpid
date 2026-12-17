/* Speaking to the card directly.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-3.0-only
 *
 * A key listing has nothing to say about PINs, and gpg's own card commands ask
 * questions rather than take arguments. So these go through scdaemon, as raw
 * ISO 7816 commands, the same road the shell takes.
 *
 * The status word is the card's whole answer. Two of its shapes matter more
 * than the rest: 63CX says how many attempts remain, and 6982 or 6983 are
 * what some cards return instead — the count then has to be fetched
 * separately, which is why a wrong PIN can otherwise look like a card fault.
 */
#include "pgpid.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/**
 * Send one command to the card and keep its status word.
 *
 * Only commands whose answer is the status word alone: that is all any of
 * these need, and reading a longer answer as if it were short would take two
 * bytes of data for the verdict.
 */
bool pgpid_card_apdu(const char *apdu, char *sw, size_t max)
{
    char command[512];
    snprintf(command, sizeof command, "SCD APDU %.400s", apdu);

    const char *argv[8];
    size_t at = 0;
    argv[at++] = "gpg-connect-agent";
    if (pgpid_homedir) {
        argv[at++] = "--homedir";
        argv[at++] = pgpid_homedir;
    }
    argv[at++] = "--hex";
    argv[at++] = command;
    argv[at++] = "/bye";
    argv[at] = NULL;

    char out[4096];
    if (pgpid_capture(argv, out, sizeof out) < 0) {
        pgpid_error(_("Error: Cannot run gpg-connect-agent."));
        return false;
    }
    if (!strstr(out, "OK")) {
        char first[256] = "";
        size_t n = 0;
        for (const char *p = out; *p && *p != '\n' && n < sizeof first - 1; p++)
            first[n++] = *p;
        first[n] = '\0';
        pgpid_error(_("Error: %s …"), *first ? first : "The card said nothing");
        return false;
    }

    const char *at_data = strstr(out, "D[");
    if (!at_data) {
        pgpid_error(_("Error: The card answered nothing readable."));
        return false;
    }
    const char *p = strchr(at_data, ']');
    if (!p) {
        pgpid_error(_("Error: The card answered nothing readable."));
        return false;
    }
    p++;

    /* The first two bytes after the offset marker. */
    char bytes[5] = "";
    size_t got = 0;
    for (; *p && *p != '\n' && got < 4; p++) {
        if (*p == ' ' || *p == '\t')
            continue;
        if (!strchr("0123456789ABCDEFabcdef", *p))
            break;
        bytes[got++] = (*p >= 'a' && *p <= 'f') ? (char)(*p - 32) : *p;
    }
    if (got != 4) {
        pgpid_error(_("Error: The card answered %zu hex digits, not four."), got);
        return false;
    }
    bytes[4] = '\0';
    snprintf(sw, max, "%s", bytes);
    return true;
}

/**
 * What a status word means, as a return code.
 *
 * 0 when the card agreed. 192 to 194 when a code has that many attempts left,
 * blocked included — those three are what callers switch on, because they are
 * the difference between "try again" and "this card is finished". Anything
 * else comes back as its first byte, which is what ISO calls the class of the
 * problem, with a sentence saying which.
 */
int pgpid_sw_analyse(const char *raw)
{
    char sw[5] = "";
    size_t n = 0;
    for (const char *p = raw; *p && n < 4; p++) {
        if (!strchr("0123456789ABCDEFabcdef", *p))
            continue;
        sw[n++] = (*p >= 'a' && *p <= 'f') ? (char)(*p - 32) : *p;
    }
    sw[n] = '\0';
    if (n != 4) {
        pgpid_error(_("Error: Invalid status word '%s'."), raw);
        return 2;
    }

    int sw1 = (int)strtol((char[]){ sw[0], sw[1], 0 }, NULL, 16);
    int low = (int)strtol((char[]){ sw[3], 0 }, NULL, 16);
    int sw2 = (int)strtol((char[]){ sw[2], sw[3], 0 }, NULL, 16);

    if (!strcmp(sw, "9000"))
        return PGPID_OK;
    if (!strncmp(sw, "00", 2)) {
        pgpid_error(_("Error: Unknown Status Word (%s)."), sw);
        return 0x90;
    }
    if (!strcmp(sw, "6300")) {
        pgpid_error(_("Error: Verification/authentication failed (%s) - no retry info."), sw);
        return sw1;
    }
    if (!strncmp(sw, "63", 2)) {
        pgpid_error(_("Error: Verification/authentication failed (%s) - remaining "
                    "retries: %d ."), sw, low);
        return 0xC0 + low;
    }
    if (!strncmp(sw, "6C", 2)) {
        pgpid_error(_("Error: Wrong expected length (%s) - correct lenght: %d ."), sw, sw2);
        return sw1;
    }

    static const struct { const char *sw; const char *what; } KNOWN[] = {
        { "6700", "Wrong length (67 00). Incorrect Lc and/or Le." },
        { "6982", "Security status not satisfied (69 82). Likely need prior VERIFY "
                  "or secure messaging." },
        { "6983", "Authentication method blocked (69 83). PIN/method probably "
                  "blocked; follow reset/unblock procedure." },
        { "6985", "Conditions of use not satisfied (69 85). Operation not allowed "
                  "in current state." },
        { "6A82", "File / application not found (6A 82). Check AID or object "
                  "reference (P1/P2)." },
        { "6B00", "Wrong parameters P1-P2 (6B 00). Verify P1/P2 are correct for "
                  "this INS." },
        { "6D00", "INS not supported (6D 00). The card does not implement this "
                  "instruction." },
        { "6E00", "CLA not supported (6E 00). The class byte is not acceptable." },
        { "6F00", "No precise diagnosis / internal error (6F 00). Card refused "
                  "without a detailed reason." },
    };
    for (size_t i = 0; i < sizeof KNOWN / sizeof *KNOWN; i++)
        if (!strcmp(sw, KNOWN[i].sw)) {
            pgpid_error(_("Error: %s"), KNOWN[i].what);
            return sw1;
        }

    if (!strncmp(sw, "61", 2)) {
        pgpid_error(_("Error: More data available (%s) - bytes to retrieve: %d ."), sw, sw2);
        return sw1;
    }
    if (!strncmp(sw, "62", 2) || !strncmp(sw, "64", 2)) {
        pgpid_error(_("Error: Warning/non-fatal condition (%s). Check returned data "
                    "or card documentation for details."), sw);
        return sw1;
    }
    pgpid_error(_("Error: Unhandled or unknown Status Word (%s)."), sw);
    return sw1;
}

/** Put the OpenPGP application in front, before anything is asked of it. */
bool pgpid_card_select_openpgp(int *ret)
{
    char sw[8];
    if (!pgpid_card_apdu("00 A4 04 00 06 D2 76 00 01 24 01", sw, sizeof sw)) {
        *ret = PGPID_FAIL;
        return false;
    }
    *ret = pgpid_sw_analyse(sw);
    return *ret == PGPID_OK;
}

/** A string as the card wants it: its bytes, in hexadecimal, space separated. */
void pgpid_to_hex(const char *in, char *out, size_t max)
{
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        if (n + 4 >= max)
            break;
        n += (size_t)snprintf(out + n, max - n, "%s%02X", n ? " " : "", *p);
    }
    out[n] = '\0';
}

/**
 * The public key algorithms the card says it accepts, as gpg names them
 * ("rsa2048", "nistp384", "ed25519", "cv25519"...), each once, in the order
 * the card lists them, space separated, into OUT. A name accepted by one slot
 * only is listed all the same: the slot it goes to is for whoever uses it.
 *
 * Read from scdaemon's KEY-ATTR-INFO, which is the card's DO FA (OpenPGP
 * card 3.4, section 4.4.3.11). Answers how many names it found, or -1 when
 * the card says nothing of the kind -- one older than 3.4 -- which is not
 * the same as a card that accepts none.
 */
int pgpid_card_pubkey_algos(char *out, size_t max)
{
    const char *argv[8];
    size_t at = 0;
    argv[at++] = "gpg-connect-agent";
    if (pgpid_homedir) {
        argv[at++] = "--homedir";
        argv[at++] = pgpid_homedir;
    }
    argv[at++] = "SCD SERIALNO";
    argv[at++] = "SCD GETATTR KEY-ATTR-INFO";
    argv[at++] = "/bye";
    argv[at] = NULL;

    *out = '\0';
    char answer[8192];
    if (pgpid_capture(argv, answer, sizeof answer) < 0)
        return -1;

    bool announced = false;
    int found = 0;
    for (char *line = answer, *save; (line = strtok_r(line, "\n", &save)); line = NULL) {
        unsigned slot;
        char name[64];
        if (sscanf(line, "S KEY-ATTR-INFO OPENPGP.%u %63s", &slot, name) != 2
            || slot < 1 || slot > 3)
            continue;
        announced = true;
        if (pgpid_word_in(out, name))
            continue;
        size_t n = strlen(out);
        if (n + strlen(name) + 2 > max)
            break;
        snprintf(out + n, max - n, "%s%s", n ? " " : "", name);
        found++;
    }
    return announced ? found : -1;
}

/** Whether WORD is one of the space separated words of LIST. */
bool pgpid_word_in(const char *list, const char *word)
{
    size_t len = strlen(word);
    for (const char *p = list; (p = strstr(p, word)); p += len)
        if ((p == list || p[-1] == ' ') && (p[len] == ' ' || !p[len]))
            return true;
    return false;
}

/**
 * The run of gpg-connect-agent that every card object below goes through:
 * SERIALNO first, so that scdaemon has the card open, then LINES, then /bye.
 * Its answer into OUT. False when the program could not be run.
 */
static bool card_session(const char *const *lines, char *out, size_t max)
{
    const char *argv[16];
    size_t at = 0;
    argv[at++] = "gpg-connect-agent";
    if (pgpid_homedir) {
        argv[at++] = "--homedir";
        argv[at++] = pgpid_homedir;
    }
    argv[at++] = "SCD SERIALNO";
    for (size_t i = 0; lines[i] && at < 14; i++)
        argv[at++] = lines[i];
    argv[at++] = "/bye";
    argv[at] = NULL;
    *out = '\0';
    return pgpid_capture(argv, out, max) >= 0;
}

/**
 * How many bytes the card has for a certificate (DO 7F21), from the
 * "Extended capabilities" scdaemon reads as EXTCAP (mcl3). -1 when it does
 * not say, which is not the same as no room: nothing is tried then.
 */
long pgpid_card_cert_room(void)
{
    char answer[4096];
    const char *lines[] = { "SCD GETATTR EXTCAP", NULL };
    if (!card_session(lines, answer, sizeof answer))
        return -1;
    const char *at = strstr(answer, "mcl3=");
    return at ? strtol(at + 5, NULL, 10) : -1;
}

/**
 * Write the certificate in CERTFILE to the card's DO 7F21, the admin code
 * being the content of ADMINFILE. The agent asks for the code by inquiry,
 * which loopback answers from that file: no pinentry, and the code never on
 * a command line.
 */
bool pgpid_card_write_cert(const char *certfile, const char *adminfile)
{
    char inqpass[600], inqcert[600], answer[4096];
    snprintf(inqpass, sizeof inqpass, "/definqfile PASSPHRASE %s", adminfile);
    snprintf(inqcert, sizeof inqcert, "/definqfile CERTDATA %s", certfile);
    const char *lines[] = { "OPTION pinentry-mode=loopback", inqpass, inqcert,
                            "SCD WRITECERT OPENPGP.3", NULL };
    if (!card_session(lines, answer, sizeof answer))
        return false;
    return !strstr(answer, "ERR");
}

/**
 * The card's own copy of the certificate (DO 7F21) into OUTFILE. False when
 * there is none, or nothing could be read.
 */
bool pgpid_card_read_cert(const char *outfile)
{
    char datafile[600], answer[4096];
    snprintf(datafile, sizeof datafile, "/datafile %s", outfile);
    const char *lines[] = { datafile, "SCD READCERT OPENPGP.3", NULL };
    if (!card_session(lines, answer, sizeof answer) || strstr(answer, "ERR"))
        return false;
    FILE *f = fopen(outfile, "rb");
    if (!f)
        return false;
    bool some = fgetc(f) != EOF;
    fclose(f);
    return some;
}
