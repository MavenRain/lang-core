/* End-to-end ZK prove/verify integration test via build/langc CLI:
 * tests both masked binary FRI (LCF1) and recursive WHIR (LCW1) on a pure
 * cubical + F1 program, including --claim verification and 1-byte mutation refusal. */
#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef TEST_BUILD
#define TEST_BUILD "build"
#endif

static char dir_path[512], out_path[640], err_path[640];
static char out_buf[65536], err_buf[32768];

static void need(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "zk_test: failed: %s\nstdout: %s\nstderr: %s\n", what, out_buf, err_buf);
    exit(1);
  }
}

static void write_text(const char *path, const char *text) {
  FILE *f = fopen(path, "wb");
  size_t n = strlen(text);
  need(f != NULL && fwrite(text, 1, n, f) == n && fclose(f) == 0, path);
}

static size_t slurp(const char *path, char *buf, size_t cap) {
  FILE *f = fopen(path, "rb");
  size_t n;
  need(f != NULL, path);
  n = fread(buf, 1, cap - 1, f);
  need(!ferror(f) && fclose(f) == 0, path);
  buf[n] = 0;
  return n;
}

static int run_langc(char *const argv[]) {
  pid_t pid = fork();
  int status = 0;
  need(pid >= 0, "fork");
  if (!pid) {
    if (!freopen(out_path, "wb", stdout) || !freopen(err_path, "wb", stderr)) _exit(126);
    execv(argv[0], argv);
    _exit(127);
  }
  while (waitpid(pid, &status, 0) < 0) need(errno == EINTR, "waitpid");
  slurp(out_path, out_buf, sizeof(out_buf));
  slurp(err_path, err_buf, sizeof(err_buf));
  need(WIFEXITED(status), "child exited");
  return WEXITSTATUS(status);
}

static void flip_last_byte(const char *src_path, const char *dst_path) {
  FILE *in = fopen(src_path, "rb");
  FILE *out = fopen(dst_path, "wb");
  unsigned char *buf = malloc(4 * 1024 * 1024);
  size_t n;
  need(in && out && buf, "open flip");
  n = fread(buf, 1, 4 * 1024 * 1024, in);
  need(n > 64 && !ferror(in) && fclose(in) == 0, "read proof");
  buf[n - 1] ^= 0x01;
  need(fwrite(buf, 1, n, out) == n && fclose(out) == 0, "write mutated proof");
  free(buf);
}

int main(void) {
  char bin[640], src[640], claim[640], fri[640], fri_bad[640], whir[640], whir_bad[640];

  snprintf(bin, sizeof(bin), "%s/langc", TEST_BUILD);
  snprintf(dir_path, sizeof(dir_path), "/tmp/langcore-zk-XXXXXX");
  need(mkdtemp(dir_path) != NULL, "mkdtemp");
  snprintf(out_path, sizeof(out_path), "%s/out.txt", dir_path);
  snprintf(err_path, sizeof(err_path), "%s/err.txt", dir_path);
  snprintf(src, sizeof(src), "%s/prog.core", dir_path);
  snprintf(claim, sizeof(claim), "%s/claim.json", dir_path);
  snprintf(fri, sizeof(fri), "%s/proof.lcf1", dir_path);
  snprintf(fri_bad, sizeof(fri_bad), "%s/proof_bad.lcf1", dir_path);
  snprintf(whir, sizeof(whir), "%s/proof.lcw1", dir_path);
  snprintf(whir_bad, sizeof(whir_bad), "%s/proof_bad.lcw1", dir_path);

  write_text(src,
      "def Bit : Type := quot (cell {z, o}) by Tags\n"
      "def zero : Bit := make Bit z\n"
      "def one : Bit := make Bit o\n"
      "def flip : Bit -> Bit := fold Bit Bit {z => one, o => zero}\n"
      "def result : Bit := flip (flip one)\n"
      "def test lawIdem : Path Bit result one := refl\n");

  /* 1. run -> save claim JSON */
  {
    char *av[] = {bin, "run", src, "result", NULL};
    need(run_langc(av) == 0, "run result");
    need(strstr(out_buf, "\"schema\":\"core-run-v1\"") != NULL &&
         strstr(out_buf, "\"kind\":\"class\",\"size\":2,\"rank\":1") != NULL, "run trace");
    write_text(claim, out_buf);
  }

  /* 2. FRI prove + verify + mutated refusal */
  {
    char *av[] = {bin, "prove", src, fri, "result", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"schema\":\"core-prove-v1\"") != NULL,
         "FRI prove");
  }
  {
    char *av[] = {bin, "verify", "--claim", claim, src, fri, "result", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"schema\":\"core-verify-v1\"") != NULL,
         "FRI verify with claim");
  }
  flip_last_byte(fri, fri_bad);
  {
    char *av[] = {bin, "verify", src, fri_bad, "result", NULL};
    need(run_langc(av) == 1 && strstr(out_buf, "\"PROOF_INVALID\"") != NULL,
         "FRI rejects mutated proof");
  }

  /* 3. Recursive WHIR prove + verify + mutated refusal */
  {
    char *av[] = {bin, "prove", "--whir", src, whir, "result", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"schema\":\"core-prove-v2\"") != NULL &&
         strstr(out_buf, "\"format\":\"LCW1\"") != NULL, "WHIR prove");
  }
  {
    char *av[] = {bin, "verify", "--whir", "--claim", claim, src, whir, "result", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"schema\":\"core-verify-v2\"") != NULL,
         "WHIR verify with claim");
  }
  flip_last_byte(whir, whir_bad);
  {
    char *av[] = {bin, "verify", "--whir", src, whir_bad, "result", NULL};
    need(run_langc(av) == 1 && strstr(out_buf, "\"PROOF_INVALID\"") != NULL,
         "WHIR rejects mutated proof");
  }

  unlink(src);
  unlink(claim);
  unlink(fri);
  unlink(fri_bad);
  unlink(whir);
  unlink(whir_bad);
  unlink(out_path);
  unlink(err_path);
  rmdir(dir_path);
  puts("zk_test: FRI (LCF1) and recursive WHIR (LCW1) prove, verify --claim, and mutation refusal ok");
  return 0;
}
