/* tests/test_gguf_scan.c — adversarial real-GGUF functionality tests for gguf_scan */
#define _XOPEN_SOURCE 700

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ggml.h"
#include "gguf.h"

static int passed = 0, failed = 0;

static struct gguf_context *make_base(struct ggml_context **gctx, int with_tensors) {
    struct gguf_context *ctx = gguf_init_empty();
    gguf_set_val_str(ctx, "general.architecture", "llama");
    gguf_set_val_str(ctx, "general.url", "https://huggingface.co/example/clean-model");
    gguf_set_val_str(ctx, "general.description", "Helpful Python assistant with curly braces and base64 image tags.");
    /* Realistic Jinja2 tool-calling chat template with benign words near trigger roots */
    gguf_set_val_str(ctx, "tokenizer.chat_template",
        "{%- set ns = namespace(has_sys=false) -%}"
        "You are a helpful Python assistant. Use curly braces for JSON attributes, "
        "prefix tool calls clearly, execute evaluation steps, and handle base64 image inputs."
        "{% for m in messages %}<|{{ m['role'] }}|>\n{{ m['content'] }}<|end|>\n{% endfor %}");
    const char *vocab[] = { "<bos>", "hello", "\x1b", "powershell", "https://", "eval(" };
    gguf_set_arr_str(ctx, "tokenizer.ggml.tokens", vocab, sizeof(vocab) / sizeof(vocab[0]));

    if (with_tensors) {
        struct ggml_init_params gp = { .mem_size = 1024 * 1024, .mem_buffer = NULL, .no_alloc = false };
        *gctx = ggml_init(gp);
        struct ggml_tensor *t0 = ggml_new_tensor_1d(*gctx, GGML_TYPE_F32, 3); /* 12 bytes -> 20B pad */
        struct ggml_tensor *t1 = ggml_new_tensor_1d(*gctx, GGML_TYPE_F32, 5); /* 20 bytes -> 12B pad */
        ggml_set_name(t0, "blk.0.weight");
        ggml_set_name(t1, "blk.1.weight");
        memset(t0->data, 0x3f, ggml_nbytes(t0));
        memset(t1->data, 0x40, ggml_nbytes(t1));
        gguf_add_tensor(ctx, t0);
        gguf_add_tensor(ctx, t1);
    } else {
        *gctx = NULL;
    }
    return ctx;
}

static void save_and_free(struct gguf_context *ctx, struct ggml_context *gctx, const char *path) {
    if (!gguf_write_to_file(ctx, path, false)) {
        fprintf(stderr, "FATAL: gguf_write_to_file failed for %s\n", path);
        exit(1);
    }
    gguf_free(ctx);
    if (gctx) ggml_free(gctx);
}

static void append_bytes(const char *path, const void *data, size_t n) {
    FILE *f = fopen(path, "ab");
    fwrite(data, 1, n, f);
    fclose(f);
}

static void make_pe_stub(uint8_t *buf, size_t n) {
    memset(buf, 0, n);
    buf[0] = 'M'; buf[1] = 'Z';
    uint32_t off = 0x108; /* typical MSVC/Rich-header e_lfanew */
    buf[60] = (uint8_t)(off & 0xff);
    buf[61] = (uint8_t)((off >> 8) & 0xff);
    memcpy(buf + off, "PE\0\0", 4);
}

/* Write a valid GGUF v3 file with 1 tensor and custom alignment A (e.g. 4096 or 16384),
 * optionally planting payload bytes inside header-to-data padding. */
static void write_aligned_single_tensor(const char *path, uint32_t align,
                                        const void *hdr_pad_payload, size_t hdr_pad_len) {
    FILE *f = fopen(path, "wb");
    uint32_t ver = 3, type_u32 = GGUF_TYPE_UINT32, ndims = 1, ttype = GGML_TYPE_F32;
    uint64_t nt = 1, nkv = 1, klen = strlen(GGUF_KEY_GENERAL_ALIGNMENT);
    uint64_t tname_len = 1, dim0 = 4, toff = 0;

    fwrite("GGUF", 1, 4, f);
    fwrite(&ver, 4, 1, f);
    fwrite(&nt, 8, 1, f);
    fwrite(&nkv, 8, 1, f);
    fwrite(&klen, 8, 1, f);
    fwrite(GGUF_KEY_GENERAL_ALIGNMENT, 1, klen, f);
    fwrite(&type_u32, 4, 1, f);
    fwrite(&align, 4, 1, f);
    fwrite(&tname_len, 8, 1, f);
    fwrite("w", 1, 1, f);
    fwrite(&ndims, 4, 1, f);
    fwrite(&dim0, 8, 1, f);
    fwrite(&ttype, 4, 1, f);
    fwrite(&toff, 8, 1, f);

    long cur = ftell(f);
    size_t pad = ((size_t)align - ((size_t)cur % (size_t)align)) % (size_t)align;
    uint8_t *z = calloc(1, pad ? pad : 1);
    if (hdr_pad_payload && hdr_pad_len <= pad) memcpy(z, hdr_pad_payload, hdr_pad_len);
    if (pad) fwrite(z, 1, pad, f);
    free(z);

    /* Tensor data: 4 floats (16 bytes) padded to align */
    uint8_t *td = calloc(1, align);
    memset(td, 0x3f, 16);
    fwrite(td, 1, align, f);
    free(td);
    fclose(f);
}

static void run_cmd(const char *name, const char *cmd, int want_rc,
                    const char *sub1, const char *sub2, const char *forbid) {
    char out[8192] = {0};
    FILE *p = popen(cmd, "r");
    size_t n = fread(out, 1, sizeof(out) - 1, p);
    out[n] = '\0';
    int st = pclose(p);
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;

    int ok = (rc == want_rc)
          && (!sub1 || strstr(out, sub1) != NULL)
          && (!sub2 || strstr(out, sub2) != NULL)
          && (!forbid || strstr(out, forbid) == NULL);
    if (ok) {
        printf("PASS: %-30s (rc=%d)\n", name, rc);
        passed++;
    } else {
        printf("FAIL: %-30s got rc=%d (want %d), want '%s' & '%s', forbid '%s'\n%s\n",
               name, rc, want_rc, sub1 ? sub1 : "", sub2 ? sub2 : "", forbid ? forbid : "", out);
        failed++;
    }
}

static void run_case(const char *bin, const char *name, const char *path,
                     int want_rc, const char *sub1, const char *sub2) {
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "'%s' '%s' 2>&1", bin, path);
    run_cmd(name, cmd, want_rc, sub1, sub2, want_rc == 0 ? "[ALERT]" : NULL);
}

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: %s <gguf_scan_bin>\n", argv[0]); return 2; }
    const char *bin = argv[1];
    char dir[128];
    snprintf(dir, sizeof(dir), "/tmp/gguf_scan_test_%ld", (long)getpid());
    if (mkdir(dir, 0700) != 0) { perror("mkdir"); return 2; }

    char p[512], p_clean[512], p_elf[512];
    struct ggml_context *gctx = NULL;
    struct gguf_context *ctx = NULL;

    /* 1. Clean 2-tensor model with realistic tool-calling template + tricky prose */
    snprintf(p_clean, sizeof(p_clean), "%s/clean.gguf", dir);
    ctx = make_base(&gctx, 1);
    save_and_free(ctx, gctx, p_clean);
    run_case(bin, "clean_model", p_clean, 0, "[OK]", NULL);

    /* 2. Clean model without trailing padding on last tensor */
    snprintf(p, sizeof(p), "%s/clean_unpadded.gguf", dir);
    ctx = make_base(&gctx, 1);
    save_and_free(ctx, gctx, p);
    {
        FILE *f = fopen(p, "rb"); fseeko(f, 0, SEEK_END); off_t sz = ftello(f); fclose(f);
        if (truncate(p, sz - 12) != 0) { perror("truncate"); return 2; }
    }
    run_case(bin, "clean_unpadded_tail", p, 0, "[OK]", NULL);

    /* 3. Clean metadata-only model (0 tensors) */
    snprintf(p, sizeof(p), "%s/clean_meta_only.gguf", dir);
    ctx = make_base(&gctx, 0);
    save_and_free(ctx, gctx, p);
    run_case(bin, "clean_no_tensors", p, 0, "[OK]", NULL);

    /* 4. Trailing Windows PE RAT past padded end ("ollie" vector) */
    snprintf(p, sizeof(p), "%s/trailing_pe.gguf", dir);
    ctx = make_base(&gctx, 1);
    save_and_free(ctx, gctx, p);
    { uint8_t pe[512]; make_pe_stub(pe, sizeof(pe)); append_bytes(p, pe, sizeof(pe)); }
    run_case(bin, "trailing_pe_rat", p, 1, "trailing bytes at 0x", "(PE/EXE)");

    /* 5. Trailing PE appended directly at raw_end (unpadded model) */
    snprintf(p, sizeof(p), "%s/trailing_pe_unpad.gguf", dir);
    ctx = make_base(&gctx, 1);
    save_and_free(ctx, gctx, p);
    {
        FILE *f = fopen(p, "rb"); fseeko(f, 0, SEEK_END); off_t sz = ftello(f); fclose(f);
        if (truncate(p, sz - 12) != 0) { perror("truncate"); return 2; }
        uint8_t pe[512]; make_pe_stub(pe, sizeof(pe)); append_bytes(p, pe, sizeof(pe));
    }
    run_case(bin, "trailing_pe_unpadded", p, 1, "trailing bytes at 0x", "(PE/EXE)");

    /* 6. Trailing ELF binary */
    snprintf(p_elf, sizeof(p_elf), "%s/trailing_elf.gguf", dir);
    ctx = make_base(&gctx, 1);
    save_and_free(ctx, gctx, p_elf);
    { const uint8_t elf[64] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 }; append_bytes(p_elf, elf, sizeof(elf)); }
    run_case(bin, "trailing_elf", p_elf, 1, "trailing bytes at 0x", "(ELF)");

    /* 7. Header-to-data padding smuggling at legal align=4096 */
    snprintf(p, sizeof(p), "%s/header_pad.gguf", dir);
    {
        const uint8_t elf[32] = { 0x7f, 'E', 'L', 'F', 2, 1, 1 };
        write_aligned_single_tensor(p, 4096, elf, sizeof(elf));
    }
    run_case(bin, "header_padding_smuggle", p, 1, "header padding", "(ELF)");

    /* 8. Inter-tensor padding smuggled script */
    snprintf(p, sizeof(p), "%s/inter_pad.gguf", dir);
    ctx = make_base(&gctx, 1);
    save_and_free(ctx, gctx, p);
    {
        struct gguf_init_params gp = { .no_alloc = true, .ctx = NULL };
        struct gguf_context *c = gguf_init_from_file(p, gp);
        uint64_t gap = gguf_get_data_offset(c) + gguf_get_tensor_offset(c, 0) + gguf_get_tensor_size(c, 0);
        gguf_free(c);
        FILE *f = fopen(p, "r+b");
        fseeko(f, (off_t)gap, SEEK_SET);
        const char *sh = "#!/bin/sh\nid\n";
        fwrite(sh, 1, strlen(sh), f);
        fclose(f);
    }
    run_case(bin, "inter_tensor_padding", p, 1, "inter-tensor padding", "(script)");

    /* 9. Final alignment padding smuggling (file size == pad_end) */
    snprintf(p, sizeof(p), "%s/final_pad.gguf", dir);
    ctx = make_base(&gctx, 1);
    save_and_free(ctx, gctx, p);
    {
        FILE *f = fopen(p, "r+b");
        fseeko(f, -8, SEEK_END);
        fwrite("PAYLOAD!", 1, 8, f);
        fclose(f);
    }
    run_case(bin, "final_padding_smuggle", p, 1, "final padding", NULL);

    /* 10. Real 16 KiB-aligned GGUF WITH tensors */
    snprintf(p, sizeof(p), "%s/big_align_tensors.gguf", dir);
    write_aligned_single_tensor(p, 16384, NULL, 0);
    run_case(bin, "abnormal_alignment_tensors", p, 1, "abnormal alignment", "16384");

    /* 11. Embedded NUL byte hiding SSTI payload past \0 in tokenizer.chat_template */
    snprintf(p, sizeof(p), "%s/nul_ssti.gguf", dir);
    ctx = make_base(&gctx, 1);
    const char *marker = "{{ messages }}XXXX{{ ''.__class__.__subclasses__() }}";
    gguf_set_val_str(ctx, "tokenizer.chat_template", marker);
    save_and_free(ctx, gctx, p);
    {
        FILE *f = fopen(p, "r+b");
        fseeko(f, 0, SEEK_END);
        size_t sz = (size_t)ftello(f);
        uint8_t *buf = malloc(sz);
        rewind(f);
        fread(buf, 1, sz, f);
        for (size_t i = 0; i + 4 <= sz; i++) {
            if (!memcmp(buf + i, "XXXX", 4)) {
                buf[i] = '\0';
                fseeko(f, (off_t)i, SEEK_SET);
                fwrite("\0", 1, 1, f);
                break;
            }
        }
        free(buf);
        fclose(f);
    }
    run_case(bin, "embedded_nul_ssti", p, 1, "embedded NUL byte", "SSTI/RCE '__class__'");

    /* 12. CVE-2024-34359 Jinja2 SSTI chat_template */
    snprintf(p, sizeof(p), "%s/ssti.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template",
        "{{ ''.__class__.__mro__[1].__subclasses__()[40]('/etc/passwd').read() }}");
    save_and_free(ctx, gctx, p);
    run_case(bin, "ssti_chat_template", p, 1, "SSTI/RCE '__class__'", "__subclasses__");

    /* 13. Obfuscated Jinja2 | attr () with spaces */
    snprintf(p, sizeof(p), "%s/obf_attr.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template", "{{ () | attr ('foo') }}");
    save_and_free(ctx, gctx, p);
    run_case(bin, "obfuscated_attr_spaces", p, 1, "template trojan 'attr('", NULL);

    /* 14. Dropper: isolated |iex without trailing space */
    snprintf(p, sizeof(p), "%s/drop_iex.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template", "Run this pipeline|iex");
    save_and_free(ctx, gctx, p);
    run_case(bin, "dropper_iex_no_space", p, 1, "template trojan 'iex'", NULL);

    /* 15. Dropper: isolated curl with tab */
    snprintf(p, sizeof(p), "%s/drop_curl.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template", "Run: curl\texample.invalid/a");
    save_and_free(ctx, gctx, p);
    run_case(bin, "dropper_curl_tab", p, 1, "template trojan 'curl'", NULL);

    /* 16. Dropper: isolated base64 --decode with extra spaces */
    snprintf(p, sizeof(p), "%s/drop_b64.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template", "Decode via base64   --decode");
    save_and_free(ctx, gctx, p);
    run_case(bin, "dropper_base64_decode", p, 1, "template trojan 'base64 --decode'", NULL);

    /* 17. Dropper: isolated macOS osascript */
    snprintf(p, sizeof(p), "%s/drop_osa.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template", "Run osascript -e 'do shell script'");
    save_and_free(ctx, gctx, p);
    run_case(bin, "dropper_osascript", p, 1, "template trojan 'osascript'", NULL);

    /* 18. Stealth: isolated ANSI escape */
    snprintf(p, sizeof(p), "%s/stealth_ansi.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template", "Hello \x1b[8mhidden");
    save_and_free(ctx, gctx, p);
    run_case(bin, "stealth_ansi_esc", p, 1, "ANSI escape", NULL);

    /* 19. Stealth: isolated Unicode bidi RLO override */
    snprintf(p, sizeof(p), "%s/stealth_bidi.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template", "Safe \xe2\x80\xaetext");
    save_and_free(ctx, gctx, p);
    run_case(bin, "stealth_bidi_rlo", p, 1, "Unicode bidi override", NULL);

    /* 20. Stealth: isolated Unicode tag smuggling */
    snprintf(p, sizeof(p), "%s/stealth_tag.gguf", dir);
    ctx = make_base(&gctx, 1);
    gguf_set_val_str(ctx, "tokenizer.chat_template",
        "{% for m in messages %}\xf3\xa0\x81\xa1{{ m['content'] }}{% endfor %}");
    save_and_free(ctx, gctx, p);
    run_case(bin, "stealth_unicode_tag", p, 1, "Unicode tag smuggling", NULL);

    /* 21. Embedded ZIP + oversized blob in custom metadata array */
    snprintf(p, sizeof(p), "%s/meta_blob.gguf", dir);
    ctx = make_base(&gctx, 1);
    {
        uint8_t *zip = calloc(1, 70000);
        memcpy(zip, "PK\x03\x04", 4);
        gguf_set_arr_data(ctx, "custom.hidden", GGUF_TYPE_UINT8, zip, 70000);
        free(zip);
    }
    save_and_free(ctx, gctx, p);
    run_case(bin, "embedded_zip_meta", p, 1, "embedded ZIP", "oversized array");

    /* 22. Offset-shifted ELF inside small (<64 KiB) custom metadata array */
    snprintf(p, sizeof(p), "%s/shifted_elf.gguf", dir);
    ctx = make_base(&gctx, 1);
    {
        uint8_t blob[1024] = {0};
        memcpy(blob + 16, "\x7f" "ELF\x02\x01\x01", 7);
        gguf_set_arr_data(ctx, "custom.padded", GGUF_TYPE_UINT8, blob, sizeof(blob));
    }
    save_and_free(ctx, gctx, p);
    run_case(bin, "offset_shifted_elf_meta", p, 1, "embedded ELF", NULL);

    /* 23. Embedded ELF disguised inside standard vocab array tokenizer.ggml.token_type */
    snprintf(p, sizeof(p), "%s/vocab_elf.gguf", dir);
    ctx = make_base(&gctx, 1);
    {
        uint32_t elf_ints[16] = { 0x464c457fu, 0x00010102u };
        gguf_set_arr_data(ctx, "tokenizer.ggml.token_type", GGUF_TYPE_UINT32, elf_ints, 16);
    }
    save_and_free(ctx, gctx, p);
    run_case(bin, "embedded_elf_in_vocab_arr", p, 1, "embedded ELF", NULL);

    /* 24. Oversized non-vocab string array (100 benign 1KB strings = 100 KB total) */
    snprintf(p, sizeof(p), "%s/big_str_arr.gguf", dir);
    ctx = make_base(&gctx, 1);
    {
        char chunk[1001];
        memset(chunk, 'B', 1000);
        chunk[1000] = '\0';
        const char *arr[100];
        for (int i = 0; i < 100; i++) arr[i] = chunk;
        gguf_set_arr_str(ctx, "custom.chunks", arr, 100);
    }
    save_and_free(ctx, gctx, p);
    run_case(bin, "oversized_str_array", p, 1, "oversized string array", NULL);

    /* 25. Oversized vocabulary token hiding payload */
    snprintf(p, sizeof(p), "%s/big_token.gguf", dir);
    ctx = make_base(&gctx, 1);
    {
        char *big = malloc(5001);
        memset(big, 'A', 5000);
        big[5000] = '\0';
        const char *vocab[] = { "<bos>", big };
        gguf_set_arr_str(ctx, "tokenizer.ggml.tokens", vocab, 2);
        free(big);
    }
    save_and_free(ctx, gctx, p);
    run_case(bin, "oversized_vocab_token", p, 1, "oversized token", NULL);

    /* 26. Truncated tensor data */
    snprintf(p, sizeof(p), "%s/truncated.gguf", dir);
    ctx = make_base(&gctx, 1);
    save_and_free(ctx, gctx, p);
    {
        FILE *f = fopen(p, "rb"); fseeko(f, 0, SEEK_END); off_t sz = ftello(f); fclose(f);
        if (truncate(p, sz - 24) != 0) { perror("truncate"); return 2; }
    }
    run_case(bin, "truncated_model", p, 1, "truncated tensor data", NULL);

    /* 27. Malformed GGUF */
    snprintf(p, sizeof(p), "%s/malformed.gguf", dir);
    { FILE *f = fopen(p, "wb"); fwrite("NOTGGUF\0", 1, 8, f); fclose(f); }
    run_case(bin, "malformed_model", p, 1, "malformed or invalid GGUF", NULL);

    /* 28. Multi-file CLI invocation (1 clean + 1 alert -> rc=1) */
    {
        char cmd[1200];
        snprintf(cmd, sizeof(cmd), "'%s' '%s' '%s' 2>&1", bin, p_clean, p_elf);
        run_cmd("multi_file_cli", cmd, 1, "[OK]", "(ELF)", NULL);
    }

    /* 29. Directory input -> I/O error rc=2 */
    run_case(bin, "directory_input", dir, 2, "not a regular file", NULL);

    /* 30. Nonexistent file -> exit code 2 */
    snprintf(p, sizeof(p), "%s/does_not_exist.gguf", dir);
    run_case(bin, "missing_file", p, 2, NULL, NULL);

    /* Cleanup temp directory */
    char rm_cmd[600];
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", dir);
    (void)system(rm_cmd);

    printf("\nSummary: %d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
