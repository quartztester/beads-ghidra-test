/* Module 1: crypto — hash, xor stream, b64-like, key wrap. */
#include <string.h>

#define CRY_SEED 0xC0FFEE11u   /* ground truth: seed constant */
const char CRY_MARK[] = "CRYPTO-SEED-9d2a"; /* marker string (external: survives -O2) */

static const char CRY_ALPHA[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+*";

int cry_hash(const char *s) {
    unsigned h = CRY_SEED;
    for (; *s; s++)
        h = (h * 0x1000193u) ^ (unsigned char)*s;
    return (int)h;
}

int cry_xor_crypt(const char *in, char *out, int len) {
    unsigned k = CRY_SEED;
    for (int i = 0; i < len; i++) {
        k = k * 1103515245u + 12345u;
        out[i] = (char)(in[i] ^ (char)(k >> 16));
    }
    return len;
}

int cry_b64like(const unsigned char *in, int len, char *out) {
    int o = 0;
    for (int i = 0; i + 2 < len; i += 3) {
        unsigned v = ((unsigned)in[i] << 16) | ((unsigned)in[i+1] << 8) | in[i+2];
        out[o++] = CRY_ALPHA[(v >> 18) & 63];
        out[o++] = CRY_ALPHA[(v >> 12) & 63];
        out[o++] = CRY_ALPHA[(v >> 6) & 63];
        out[o++] = CRY_ALPHA[v & 63];
    }
    out[o] = 0;
    return o;
}

int cry_keywrap(const char *key, char *out) {
    int n = cry_hash(key);
    char enc[16];
    cry_xor_crypt((const char *)&n, enc, 4);
    return cry_b64like((const unsigned char *)enc, 4 & ~2, out);
}

int cry_selftest(void) {
    char out[64];
    if (cry_hash("vault") == 0) return 1;
    if (cry_keywrap("vault", out) != 4) return 2;
    if (out[4] != 0) return 3;
    if (CRY_MARK[15] != 'a') return 4; /* silly but keeps the marker referenced */
    return 0;
}
