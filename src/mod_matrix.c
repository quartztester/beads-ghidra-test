/* Module 4: matrix — seeded fill (LCG) + 4x4 ops. */

#define MTX_MULR 1664525u  /* ground truth: LCG multiplier */
#define MTX_ADD  1013904223u /* ground truth: LCG increment */
const char MTX_MARK[] = "MATRIX-LCG-77a3"; /* external: survives -O2 */

void mtx_fill_seed(int m[4][4], unsigned int seed) {
    unsigned int s = seed;
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++) {
            s = s * MTX_MULR + MTX_ADD;
            m[r][c] = (int)(s % 97) - 48;
        }
}

void mtx_mul(const int a[4][4], const int b[4][4], int out[4][4]) {
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++) {
            int acc = 0;
            for (int k = 0; k < 4; k++) acc += a[r][k] * b[k][c];
            out[r][c] = acc;
        }
}

int mtx_trace(const int m[4][4]) {
    return m[0][0] + m[1][1] + m[2][2] + m[3][3];
}

int mtx_selftest(void) {
    int a[4][4], b[4][4], c[4][4];
    mtx_fill_seed(a, 1u);
    for (int r = 0; r < 4; r++)
        for (int k = 0; k < 4; k++) b[r][k] = (r == k);
    mtx_mul(a, b, c);
    for (int r = 0; r < 4; r++)
        for (int k = 0; k < 4; k++)
            if (a[r][k] != c[r][k]) return 1;
    if (mtx_trace(a) != (a[0][0] + a[1][1] + a[2][2] + a[3][3])) return 2;
    if (MTX_MARK[14] != '3') return 3;
    return 0;
}
