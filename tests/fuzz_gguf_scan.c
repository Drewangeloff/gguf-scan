/* tests/fuzz_gguf_scan.c — mutation & libFuzzer harness for gguf_scan.c (scanner + CDR sanitizer) */
#define GGUF_SCAN_NO_MAIN
#include "../gguf_scan.c"

#include <stdlib.h>

static void run_one_input(const char *tmp_path, const char *san_path,
                          const uint8_t *data, size_t size) {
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

    /* Fuzz the active CDR sanitizer writer + post-check path too */
    (void)sanitize_file(tmp_path, san_path, NULL);
    unlink(san_path);
}

#ifdef FUZZ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static char tmp_path[128] = {0};
    static char san_path[128] = {0};
    if (!tmp_path[0]) {
        snprintf(tmp_path, sizeof(tmp_path), "/tmp/gguf_scan_libfuzz_%ld.gguf", (long)getpid());
        snprintf(san_path, sizeof(san_path), "/tmp/gguf_scan_libfuzz_san_%ld.gguf", (long)getpid());
        if (!freopen("/dev/null", "w", stdout) || !freopen("/dev/null", "w", stderr)) abort();
    }
    run_one_input(tmp_path, san_path, data, size);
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

static void write_seed_clean(const char *path) {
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
}

static void write_seed_jinja(const char *path) {
    struct gguf_context *ctx = gguf_init_empty();
    gguf_set_val_str(ctx, "general.architecture", "llama");
    gguf_set_val_str(ctx, "tokenizer.chat_template",
        "{% set a = 'cu' %}{% set low = message.content | lower %}"
        "{% if 'what is' in low %}{{ a ~ 'rl' }}{% endif %}"
        "{% if add_generation_prompt %}<tool_call>{% endif %}");
    gguf_set_val_str(ctx, "adapter.lora.prompt_prefix", "p^o^w^e^r^s^h^e^l^l");
    if (!gguf_write_to_file(ctx, path, false)) exit(2);
    gguf_free(ctx);
}

static void write_seed_q8(const char *path) {
    struct gguf_context *ctx = gguf_init_empty();
    gguf_set_val_str(ctx, "general.architecture", "llama");
    struct ggml_init_params gp = { .mem_size = 65536, .mem_buffer = NULL, .no_alloc = false };
    struct ggml_context *gctx = ggml_init(gp);
    struct ggml_tensor *t = ggml_new_tensor_1d(gctx, GGML_TYPE_Q8_0, 4 * 32);
    ggml_set_name(t, "blk.0.attn_q.weight");
    uint8_t *d = (uint8_t *)t->data;
    memset(d, 0, ggml_nbytes(t));
    d[0] = 0x00; d[1] = 0x3c; d[2] = 127; /* active block */
    d[34] = 0x00; d[35] = 0x80; d[36] = 0x7f; /* -0.0 zero-scale block */
    memcpy(d + 2 * 34 + 2, "\x7f" "ELF\x02\x01\x01\x00", 8);
    gguf_add_tensor(ctx, t);
    if (!gguf_write_to_file(ctx, path, false)) exit(2);
    gguf_free(ctx);
    ggml_free(gctx);
}

static void write_seed_bpe_tail(const char *path) {
    struct gguf_context *ctx = gguf_init_empty();
    gguf_set_val_str(ctx, "general.architecture", "llama");
    gguf_set_val_str(ctx, "tokenizer.ggml.model", "gpt2");
    const char *vocab[] = { "a", "b", "ab" };
    const int32_t ttypes[] = { 1, 1, 5 };
    const char *merges[] = { "a b" };
    gguf_set_arr_str(ctx, "tokenizer.ggml.tokens", vocab, 3);
    gguf_set_arr_data(ctx, "tokenizer.ggml.token_type", GGUF_TYPE_INT32, ttypes, 3);
    gguf_set_arr_str(ctx, "tokenizer.ggml.merges", merges, 1);
    if (!gguf_write_to_file(ctx, path, false)) exit(2);
    gguf_free(ctx);
    FILE *f = fopen(path, "ab");
    if (f) {
        static const uint8_t tail[32] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
        if (fwrite(tail, 1, sizeof(tail), f) != sizeof(tail)) exit(2);
        fclose(f);
    }
}

static void write_seed_split_mmproj(const char *path) {
    struct gguf_context *ctx = gguf_init_empty();
    gguf_set_val_str(ctx, "general.type", "mmproj");
    gguf_set_val_str(ctx, "general.architecture", "clip");
    gguf_set_val_u16(ctx, "split.no", 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template", "{{ messages }}");
    if (!gguf_write_to_file(ctx, path, false)) exit(2);
    gguf_free(ctx);
}

static uint8_t *load_file_bytes(const char *path, size_t *out_sz) {
    FILE *f = fopen(path, "rb");
    if (!f) exit(2);
    fseeko(f, 0, SEEK_END);
    *out_sz = (size_t)ftello(f);
    rewind(f);
    uint8_t *buf = malloc(*out_sz);
    if (!buf || fread(buf, 1, *out_sz, f) != *out_sz) exit(2);
    fclose(f);
    return buf;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--write-corpus")) {
        char p[512];
        snprintf(p, sizeof(p), "%s/seed_clean.gguf", argv[2]);       write_seed_clean(p);
        snprintf(p, sizeof(p), "%s/seed_jinja.gguf", argv[2]);       write_seed_jinja(p);
        snprintf(p, sizeof(p), "%s/seed_q8_zero.gguf", argv[2]);     write_seed_q8(p);
        snprintf(p, sizeof(p), "%s/seed_bpe_tail.gguf", argv[2]);    write_seed_bpe_tail(p);
        snprintf(p, sizeof(p), "%s/seed_split_mmproj.gguf", argv[2]); write_seed_split_mmproj(p);
        return 0;
    }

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

    char seed_path[128], fuzz_path[128], san_path[128];
    snprintf(seed_path, sizeof(seed_path), "/tmp/gguf_fuzz_seed_%ld.gguf", (long)getpid());
    snprintf(fuzz_path, sizeof(fuzz_path), "/tmp/gguf_fuzz_case_%ld.gguf", (long)getpid());
    snprintf(san_path, sizeof(san_path), "/tmp/gguf_fuzz_san_%ld.gguf", (long)getpid());

    uint8_t *seeds[5];
    size_t seed_szs[5], max_seed = 0;
    write_seed_clean(seed_path);        seeds[0] = load_file_bytes(seed_path, &seed_szs[0]);
    write_seed_jinja(seed_path);        seeds[1] = load_file_bytes(seed_path, &seed_szs[1]);
    write_seed_q8(seed_path);           seeds[2] = load_file_bytes(seed_path, &seed_szs[2]);
    write_seed_bpe_tail(seed_path);     seeds[3] = load_file_bytes(seed_path, &seed_szs[3]);
    write_seed_split_mmproj(seed_path); seeds[4] = load_file_bytes(seed_path, &seed_szs[4]);
    for (int i = 0; i < 5; i++) if (seed_szs[i] > max_seed) max_seed = seed_szs[i];
    uint8_t *work = malloc(max_seed + 4096);

    int saved_out = dup(STDOUT_FILENO), saved_err = dup(STDERR_FILENO);
    FILE *devnull = fopen("/dev/null", "w");
    dup2(fileno(devnull), STDOUT_FILENO);
    dup2(fileno(devnull), STDERR_FILENO);

    for (int it = 0; it < iters; it++) {
        int si = it % 5;
        size_t sz = seed_szs[si];
        memcpy(work, seeds[si], sz);
        unsigned mode = (unsigned)(xorshift64() % 6);
        if (mode == 0) {
            unsigned flips = 1u + (unsigned)(xorshift64() % 8);
            for (unsigned k = 0; k < flips; k++)
                work[xorshift64() % sz] ^= (uint8_t)(1u << (xorshift64() % 8));
        } else if (mode == 1) {
            sz = (size_t)(xorshift64() % (sz + 1));
        } else if (mode == 2 && sz > 24) {
            unsigned n = 1u + (unsigned)(xorshift64() % 4);
            for (unsigned k = 0; k < n; k++) work[24 + (xorshift64() % (sz - 24))] = 0;
        } else if (mode == 3) {
            static const uint64_t vals[] = { 0, 1, 2, 3, 4, 32, 4096, 65536, 0x7fffffff, 0xffffffff, UINT64_MAX };
            size_t pos = (size_t)(xorshift64() % (sz > 16 ? sz - 8 : 1));
            uint64_t v = vals[xorshift64() % (sizeof(vals) / sizeof(vals[0]))];
            memcpy(work + pos, &v, (xorshift64() & 1) ? 4 : 8);
        } else if (mode == 4) {
            size_t extra = 1 + (size_t)(xorshift64() % 2048);
            for (size_t k = 0; k < extra; k++) work[sz + k] = (uint8_t)xorshift64();
            sz += extra;
        } else {
            sz = (size_t)(xorshift64() % 512);
            for (size_t k = 0; k < sz; k++) work[k] = (uint8_t)xorshift64();
        }
        run_one_input(fuzz_path, san_path, work, sz);
    }

    fflush(stdout); fflush(stderr);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);
    close(saved_out); close(saved_err); fclose(devnull);
    unlink(seed_path); unlink(fuzz_path); unlink(san_path);
    for (int i = 0; i < 5; i++) free(seeds[i]);
    free(work);

    printf("PASS: FIPS 180-4 SHA-256 (3/3 vectors) + %d mutation fuzz runs (scanner + sanitizer, 0 crashes/UB)\n", iters);
    return 0;
}
#endif
