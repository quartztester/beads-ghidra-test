/* vaultkey — small multi-module test binary for exercising beads + Ghidra + GhidraMCP
 * in parallel. Run: ./vaultkey <module> where module is one of:
 *   crypto checksum parser matrix strings audit
 */
#include <stdio.h>
#include <string.h>

int cry_hash(const char *s);
int cry_xor_crypt(const char *in, char *out, int len);
int cry_b64like(const unsigned char *in, int len, char *out);
int cry_keywrap(const char *key, char *out);
int cry_selftest(void);

unsigned int chk_crc32(const unsigned char *buf, int len);
unsigned int chk_fletcher(const unsigned char *buf, int len);
int chk_selftest(void);

int prs_parse_line(const char *line, char *key, char *val, int max);
int prs_count_kv(const char *text);
int prs_int_value(const char *text, const char *key, long *out);
int prs_selftest(void);

void mtx_fill_seed(int m[4][4], unsigned int seed);
void mtx_mul(const int a[4][4], const int b[4][4], int out[4][4]);
int mtx_trace(const int m[4][4]);
int mtx_selftest(void);

void str_rotkey(const char *in, char *out, unsigned char key);
int str_count_alpha(const char *s);
int str_is_palin_ci(const char *s);
int str_selftest(void);

typedef struct { const char *name; int (*selftest)(void); } mod_t;

static const mod_t MODS[] = {
    {"crypto", cry_selftest}, {"checksum", chk_selftest},
    {"parser", prs_selftest}, {"matrix", mtx_selftest},
    {"strings", str_selftest},
};

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("usage: %s <crypto|checksum|parser|matrix|strings|audit>\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "audit") == 0) {
        int fails = 0;
        for (unsigned i = 0; i < sizeof(MODS)/sizeof(MODS[0]); i++) {
            int r = MODS[i].selftest();
            printf("%-8s %s\n", MODS[i].name, r == 0 ? "OK" : "FAIL");
            fails += (r != 0);
        }
        return fails;
    }
    for (unsigned i = 0; i < sizeof(MODS)/sizeof(MODS[0]); i++)
        if (strcmp(argv[1], MODS[i].name) == 0)
            return MODS[i].selftest();
    fprintf(stderr, "unknown module: %s\n", argv[1]);
    return 1;
}
