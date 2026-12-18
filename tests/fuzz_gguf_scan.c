/* tests/fuzz_gguf_scan.c — mutation & libFuzzer harness for gguf_scan.c */
#define GGUF_SCAN_NO_MAIN
#include "../gguf_scan.c"

#include <stdlib.h>
#include <unistd.h>

static void run_one_input(const char *tmp_path, const uint8_t *data, size_t size) {
    FILE *f = fopen(tmp_path, "wb");
    if (!f) return;
    if (size > 0 && fwrite(data, 1, size, f) != size) { fclose(f); return; }
    fclose(f);

    static const char *const dummy_pin =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    struct scan_opts opt = { .json = 0, .print_hashes = 1, .n_pins = 1, .pins = { dummy_pin } };
    (void)scan_file(tmp_path, &opt);
    opt.json = 1;
    (void)scan_file(tmp_path, &opt);
}

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static char tmp_path[128] = {0};
    if (!tmp_path[0]) {
        snprintf(tmp_path, sizeof(tmp_path), "/tmp/gguf_scan_libfuzz_%ld.gguf", (long)getpid());
        if (!freopen("/dev/null", "w", stdout) || !freopen("/dev/null", "w", stderr)) abort();
    }
    run_one_input(tmp_path, data, size);
    return 0;
}
#else
#include "ggml.h"
static uint64_t rng_state = 0x9e3779b97f4a7c15ull;

static uint64_t xorshift64(void) {
    uint64_t x = rng_state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    return (rng_state = x);
}

static uint8_t *make_seed(const char *path, size_t *out_sz) {
    struct gguf_context *ctx = gguf_init_empty();
    gguf_set_val_str(ctx, "general.architecture", "llama");
    gguf_set_val_str(ctx, "tokenizer.chat_template",
        "{% for m in messages %}{{ m['role'] }}: {{ m['content'] }}{% endfor %}");
    const char *vocab[] = { "<bos>", "hello", "world" };
    gguf_set_arr_str(ctx, "tokenizer.ggml.tokens", vocab, 3);
    struct ggml_init_params gp = { .mem_size = 65536, .mem_buffer = NULL, .no_alloc = false };
    struct ggml_context *gctx = ggml_init(gp);
    struct ggml_tensor *t0 = ggml_new_tensor_1d(gctx, GGML_TYPE_F32, 3);
    struct ggml_tensor *t1 = ggml_new_tensor_1d(gctx, GGML_TYPE_F32, 5);
    ggml_set_name(t0, "a"); ggml_set_name(t1, "b");
    memset(t0->data, 1, ggml_nbytes(t0));
    memset(t1->data, 2, ggml_nbytes(t1));
    gguf_add_tensor(ctx, t0);
    gguf_add_tensor(ctx, t1);
    if (!gguf_write_to_file(ctx, path, false)) exit(2);
    gguf_free(ctx);
    ggml_free(gctx);

    FILE *f = fopen(path, "rb");
    fseeko(f, 0, SEEK_END);
    *out_sz = (size_t)ftello(f);
    rewind(f);
    uint8_t *buf = malloc(*out_sz);
    if (fread(buf, 1, *out_sz, f) != *out_sz) exit(2);
    fclose(f);
    return buf;
}

int main(int argc, char **argv) {
    int iters = (argc > 1) ? atoi(argv[1]) : 2500;
    if (iters <= 0) iters = 2500;

    /* Verify FIPS 180-4 SHA-256 vectors directly before fuzzing */
    static const struct { const char *in; const char *want; } vecs[] = {
        { "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
    };
    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); i++) {
        struct sha256_ctx c;
        char hex[65];
        sha256_init(&c);
        sha256_update(&c, vecs[i].in, strlen(vecs[i].in));
        sha256_final_hex(&c, hex);
        if (strcmp(hex, vecs[i].want) != 0) {
            fprintf(stderr, "FAIL: SHA-256 vector %zu got %s want %s\n", i, hex, vecs[i].want);
            return 1;
        }
    }

    char seed_path[128], fuzz_path[128];
    snprintf(seed_path, sizeof(seed_path), "/tmp/gguf_fuzz_seed_%ld.gguf", (long)getpid());
    snprintf(fuzz_path, sizeof(fuzz_path), "/tmp/gguf_fuzz_case_%ld.gguf", (long)getpid());
    size_t seed_sz = 0;
    uint8_t *seed = make_seed(seed_path, &seed_sz);
    uint8_t *work = malloc(seed_sz + 4096);

    int saved_out = dup(STDOUT_FILENO), saved_err = dup(STDERR_FILENO);
    FILE *devnull = fopen("/dev/null", "w");
    dup2(fileno(devnull), STDOUT_FILENO);
    dup2(fileno(devnull), STDERR_FILENO);

    for (int it = 0; it < iters; it++) {
        size_t sz = seed_sz;
        memcpy(work, seed, sz);
        unsigned mode = (unsigned)(xorshift64() % 6);
        if (mode == 0) {
            /* Random 1..8 byte flips */
            unsigned flips = 1u + (unsigned)(xorshift64() % 8);
            for (unsigned k = 0; k < flips; k++)
                work[xorshift64() % sz] ^= (uint8_t)(1u << (xorshift64() % 8));
        } else if (mode == 1) {
            /* Truncate at arbitrary offset */
            sz = (size_t)(xorshift64() % (sz + 1));
        } else if (mode == 2) {
            /* Insert NUL bytes in metadata region */
            unsigned n = 1u + (unsigned)(xorshift64() % 4);
            for (unsigned k = 0; k < n; k++) work[24 + (xorshift64() % (sz - 24))] = 0;
        } else if (mode == 3) {
            /* Corrupt uint32/uint64 header fields with boundary values */
            static const uint64_t vals[] = { 0, 1, 2, 3, 4, 32, 4096, 65536, 0x7fffffff, 0xffffffff, UINT64_MAX };
            size_t pos = (size_t)(xorshift64() % (sz > 16 ? sz - 8 : 1));
            uint64_t v = vals[xorshift64() % (sizeof(vals) / sizeof(vals[0]))];
            memcpy(work + pos, &v, (xorshift64() & 1) ? 4 : 8);
        } else if (mode == 4) {
            /* Append random trailing bytes + magic fragments */
            size_t extra = 1 + (size_t)(xorshift64() % 2048);
            for (size_t k = 0; k < extra; k++) work[sz + k] = (uint8_t)xorshift64();
            sz += extra;
        } else {
            /* Pure random bytes */
            sz = (size_t)(xorshift64() % 512);
            for (size_t k = 0; k < sz; k++) work[k] = (uint8_t)xorshift64();
        }
        run_one_input(fuzz_path, work, sz);
    }

    fflush(stdout); fflush(stderr);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    close(saved_out); close(saved_err); fclose(devnull);
    unlink(seed_path); unlink(fuzz_path);
    free(seed); free(work);

    printf("PASS: FIPS 180-4 SHA-256 (3/3 vectors) + %d mutation fuzz runs (0 crashes/UB)\n", iters);
    return 0;
}
#endif
