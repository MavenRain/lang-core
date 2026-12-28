/* Integration test for lang-core's SQLite + SHA3-256 content-addressed store:
 * add, query (name, type, refs, callers, dependents, find-by-signature, hash, history),
 * rename, affected (dry-run rollback), relink/cache reuse on body-only update,
 * rollback on invalid update, and export + re-check. */
#define _XOPEN_SOURCE 700
#define _DARWIN_C_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef TEST_BUILD
#define TEST_BUILD "build"
#endif

static char dir_path[512], db_path[640], out_path[640], err_path[640];
static char out_buf[131072], err_buf[32768];

static void need(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "store_test: failed: %s\nstdout: %s\nstderr: %s\n", what, out_buf, err_buf);
    exit(1);
  }
}

static void write_text(const char *path, const char *text) {
  FILE *f = fopen(path, "wb");
  size_t n = strlen(text);
  need(f != NULL, path);
  need(fwrite(text, 1, n, f) == n && fclose(f) == 0, path);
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

static void extract_hash(const char *json, char hash[65]) {
  const char *p = strstr(json, "\"hash\":\"");
  need(p != NULL, "find hash field");
  p += 8;
  memcpy(hash, p, 64);
  hash[64] = 0;
}

int main(void) {
  char bin[640], f1[640], f2[640], fbad[640], exp_dir[640], exp_src[700];
  char hash_id[65];
  struct stat st_before, st_after;

  snprintf(bin, sizeof(bin), "%s/langc", TEST_BUILD);
  snprintf(dir_path, sizeof(dir_path), "/tmp/langcore-store-XXXXXX");
  need(mkdtemp(dir_path) != NULL, "mkdtemp");
  snprintf(db_path, sizeof(db_path), "%s/core.db", dir_path);
  snprintf(out_path, sizeof(out_path), "%s/out.txt", dir_path);
  snprintf(err_path, sizeof(err_path), "%s/err.txt", dir_path);
  snprintf(f1, sizeof(f1), "%s/v1.core", dir_path);
  snprintf(f2, sizeof(f2), "%s/v2.core", dir_path);
  snprintf(fbad, sizeof(fbad), "%s/bad.core", dir_path);
  snprintf(exp_dir, sizeof(exp_dir), "%s/export", dir_path);
  snprintf(exp_src, sizeof(exp_src), "%s/lang-core.lang", exp_dir);

  write_text(f1,
      "def Bool : Type := quot (cell {f, t}) by Tags\n"
      "def no : Bool := make Bool f\n"
      "def yes : Bool := make Bool t\n"
      "def flip : Bool -> Bool := fold Bool Bool {f => yes, t => no}\n"
      "def twice : Bool -> Bool := fun (b : Bool) => flip (flip b)\n"
      "def test lawTwice : (b : Bool) -> Path Bool (twice b) b := fun (b : Bool) => refl\n");

  /* 1. add */
  {
    char *av[] = {bin, "--db", db_path, "add", f1, NULL};
    need(run_langc(av) == 0, "add v1");
    need(strstr(out_buf, "\"schema\":\"core-store-v1\"") != NULL, "store schema");
    need(strstr(out_buf, "\"ok\":true") != NULL, "add ok");
    need(strstr(out_buf, "\"tests\":1") != NULL, "add counted test");
  }

  /* 2. query name, type, refs, callers, dependents, hash, find-by-signature */
  {
    char *av[] = {bin, "--db", db_path, "query", "name", "flip", NULL};
    need(run_langc(av) == 0, "query name flip");
    need(strstr(out_buf, "\"name\":\"flip\"") != NULL, "name flip");
    extract_hash(out_buf, hash_id);
  }
  {
    char *av[] = {bin, "--db", db_path, "query", "hash", hash_id, NULL};
    need(run_langc(av) == 0, "query hash");
    need(strstr(out_buf, hash_id) != NULL, "hash present");
  }
  {
    char *av[] = {bin, "--db", db_path, "query", "callers", "flip", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"twice\"") != NULL, "callers of flip");
  }
  {
    char *av[] = {bin, "--db", db_path, "query", "dependents", "flip", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"lawTwice\"") != NULL, "dependents of flip");
  }
  {
    char *av[] = {bin, "--db", db_path, "query", "find-by-signature", "Bool -> Bool", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"flip\"") != NULL &&
         strstr(out_buf, "\"twice\"") != NULL, "find-by-signature");
  }

  /* 3. rename + history */
  {
    char *av[] = {bin, "--db", db_path, "rename", "flip", "invert", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"name\":\"invert\"") != NULL, "rename flip->invert");
  }
  {
    char *av[] = {bin, "--db", db_path, "query", "history", "invert", NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"revision\":") != NULL, "history of invert");
  }

  /* 4. affected dry-run must not mutate DB */
  write_text(f2, "def invert : Bool -> Bool := fun (b : Bool) => (fold Bool Bool {f => yes, t => no}) b\n");
  need(stat(db_path, &st_before) == 0, "stat before affected");
  {
    char *av[] = {bin, "--db", db_path, "affected", f2, NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"dry_run\":true") != NULL, "affected dry-run");
  }
  need(stat(db_path, &st_after) == 0 && st_before.st_size == st_after.st_size, "DB unchanged by affected");

  /* 5. update body with same signature triggers signature cache hits */
  {
    char *av[] = {bin, "--db", db_path, "update", f2, NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"ok\":true") != NULL, "update body");
    need(strstr(out_buf, "\"cache_hits\":5") != NULL, "signature cache hits on unchanged type");
  }

  /* 6. broken update rolls back cleanly */
  write_text(fbad, "def invert : Bool -> Bool := fun (b : Bool) => yes\n");
  {
    char *av[] = {bin, "--db", db_path, "update", fbad, NULL};
    need(run_langc(av) == 1 && strstr(out_buf, "\"PATH_BOUNDARY\"") != NULL, "broken law refused");
  }

  /* 7. export + re-check exported file */
  {
    char *av[] = {bin, "--db", db_path, "export", exp_dir, NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "\"definitions\":6") != NULL, "export 6 defs");
  }
  {
    char *av[] = {bin, "check", exp_src, NULL};
    need(run_langc(av) == 0 && strstr(out_buf, "ok\n") != NULL, "recheck exported file");
  }

  unlink(exp_src);
  rmdir(exp_dir);
  unlink(f1);
  unlink(f2);
  unlink(fbad);
  unlink(db_path);
  unlink(out_path);
  unlink(err_path);
  rmdir(dir_path);
  puts("store_test: add, queries, rename, affected, relink cache, rollback, export ok");
  return 0;
}
