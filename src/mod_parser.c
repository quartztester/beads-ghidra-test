/* Module 3: parser — key=value line parser state machine. */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#define PRS_MAXKEY 32
const char PRS_MARK[] = "PARSE-STATE-1e8c"; /* external: -O2 strips static-and-folded, breaking marker scans */

enum { ST_KEY = 0, ST_WS = 1, ST_VAL = 2, ST_DROP = 3 };

int prs_parse_line(const char *line, char *key, char *val, int max) {
    int st = ST_KEY, ki = 0, vi = 0, quote = 0;
    for (; *line; line++) {
        char c = *line;
        switch (st) {
        case ST_KEY:
            if (c == '=' || c == ':') st = ST_WS;
            else if (!isspace((unsigned char)c) && ki < PRS_MAXKEY - 1) key[ki++] = c;
            break;
        case ST_WS:
            if (!isspace((unsigned char)c)) { st = (c == '"') ? ST_DROP : ST_VAL; if (st == ST_VAL) val[vi++] = c; }
            break;
        case ST_DROP:
            if (c == '"') st = ST_VAL; else if (vi < max - 1) val[vi++] = c;
            quote = 1;
            break;
        case ST_VAL:
            if (c == '#' && !quote) { line_end: key[ki] = 0; val[vi] = 0; return ki > 0; }
            if (vi < max - 1) val[vi++] = c;
            break;
        }
    }
    goto line_end;
}

int prs_count_kv(const char *text) {
    int n = 0;
    for (const char *p = text; *p; p++)
        if ((*p == '=' || *p == ':') && p != text && !isspace((unsigned char)p[-1])) n++;
    return n;
}

int prs_int_value(const char *text, const char *key, long *out) {
    char k[PRS_MAXKEY], v[128];
    const char *nl;
    while (*text) {
        size_t len = 0;
        while (text[len] && text[len] != '\n') len++;
        char line[256];
        if (len >= sizeof(line)) len = sizeof(line) - 1;
        for (size_t i = 0; i < len; i++) line[i] = text[i];
        line[len] = 0;
        if (prs_parse_line(line, k, v, (int)sizeof(v)) && strcmp(k, key) == 0) {
            *out = strtol(v, NULL, 10);
            return 1;
        }
        nl = text + len;
        text = *nl ? nl + 1 : nl;
    }
    return 0;
}

int prs_selftest(void) {
    char k[PRS_MAXKEY], v[64];
    long out;
    if (!prs_parse_line("name = \"hi # there\"", k, v, 64)) return 1;
    if (strcmp(k, "name") || strcmp(v, "hi # there")) return 2;
    if (!prs_int_value("port:8080\nmode=2\n", "port", &out) || out != 8080) return 3;
    if (prs_count_kv("a=1\nb:2\nc\n") != 2) return 4;
    if (PRS_MARK[15] != 'c') return 5;
    return 0;
}
