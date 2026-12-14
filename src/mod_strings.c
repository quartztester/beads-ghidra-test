/* Module 5: strings — rot-key obfuscation + text stats. */
#include <ctype.h>
#include <string.h>

#define STR_KEY 0x5Au /* ground truth: rot key */
const char STR_MARK[] = "STRROT-KEY-55b9"; /* external: survives -O2 */

/* shift printable ASCII by key mod 94 starting at 33; other bytes pass through */
void str_rotkey(const char *in, char *out, unsigned char key) {
    int i;
    for (i = 0; in[i]; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c >= 33 && c <= 126)
            out[i] = (char)(33 + (c - 33 + key) % 94);
        else
            out[i] = (char)c;
    }
    out[i] = 0;
}

int str_count_alpha(const char *s) {
    int n = 0;
    for (; *s; s++)
        if (isalpha((unsigned char)*s)) n++;
    return n;
}

int str_is_palin_ci(const char *s) {
    int i = 0, j = 0;
    while (s[j]) j++;
    j--;
    while (i < j) {
        while (i < j && !isalnum((unsigned char)s[i])) i++;
        while (i < j && !isalnum((unsigned char)s[j])) j--;
        if (tolower((unsigned char)s[i]) != tolower((unsigned char)s[j])) return 0;
        i++; j--;
    }
    return 1;
}

int str_selftest(void) {
    char buf[64];
    str_rotkey("hello", buf, 0);
    if (strcmp(buf, "hello") != 0) return 1;
    str_rotkey("hello", buf, STR_KEY); /* 'h' -> 33+(104-33+90)%94 = 'd' */
    if (buf[0] != 'd') return 2;
    if (!str_is_palin_ci("A man, a plan, a canal: Panama")) return 3;
    if (STR_MARK[14] != '9') return 4;
    return 0;
}
