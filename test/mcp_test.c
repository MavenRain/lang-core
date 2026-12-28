/* Integration test for lang-core's stdio JSON-RPC MCP server:
 * legacy initialize, tools/list, check_json (ok + refuse), fmt, run,
 * and modern server/discover. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef TEST_BUILD
#define TEST_BUILD "build"
#endif
#ifndef TEST_ROOT
#define TEST_ROOT "."
#endif

static char reply[65536];

static void need(int ok, const char *what) {
  if (!ok) {
    fprintf(stderr, "mcp_test: failed: %s\nreply: %s\n", what, reply);
    exit(1);
  }
}

static void send_line(int fd, const char *line) {
  size_t n = strlen(line), off = 0;
  while (off < n) {
    ssize_t w = write(fd, line + off, n - off);
    if (w < 0 && errno == EINTR) continue;
    need(w > 0, "write to mcp stdin");
    off += (size_t)w;
  }
}

static void read_line(FILE *f) {
  need(fgets(reply, sizeof(reply), f) != NULL, "read line from mcp stdout");
}

int main(void) {
  char bin[640];
  int to_child[2], from_child[2];
  pid_t pid;
  FILE *rf;
  int status = 0;

  snprintf(bin, sizeof(bin), "%s/langc", TEST_BUILD);
  need(pipe(to_child) == 0 && pipe(from_child) == 0, "pipe");
  pid = fork();
  need(pid >= 0, "fork");
  if (!pid) {
    close(to_child[1]);
    close(from_child[0]);
    if (chdir(TEST_ROOT) || dup2(to_child[0], STDIN_FILENO) < 0 ||
        dup2(from_child[1], STDOUT_FILENO) < 0) _exit(126);
    close(to_child[0]);
    close(from_child[1]);
    execl(bin, bin, "mcp", (char *)NULL);
    _exit(127);
  }
  close(to_child[0]);
  close(from_child[1]);
  rf = fdopen(from_child[0], "rb");
  need(rf != NULL, "fdopen");

  /* 1. Legacy initialize handshake */
  send_line(to_child[1],
      "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
      "\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},"
      "\"clientInfo\":{\"name\":\"test\",\"version\":\"1.0\"}}}\n");
  read_line(rf);
  need(strstr(reply, "\"name\":\"lang-core\"") != NULL &&
       strstr(reply, "\"version\":\"0.1.0\"") != NULL, "initialize serverInfo");

  send_line(to_child[1], "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n");

  /* 2. tools/list */
  send_line(to_child[1], "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n");
  read_line(rf);
  need(strstr(reply, "\"name\":\"check_json\"") != NULL &&
       strstr(reply, "\"name\":\"run\"") != NULL &&
       strstr(reply, "\"name\":\"prove\"") != NULL &&
       strstr(reply, "\"name\":\"verify\"") != NULL &&
       strstr(reply, "\"compile\"") == NULL &&
       strstr(reply, "\"gguf\"") == NULL, "clean domain-free tools/list");

  /* 3. check_json ok */
  send_line(to_child[1],
      "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
      "\"params\":{\"name\":\"check_json\",\"arguments\":{\"file\":\"test/fixtures/tw2.core\"}}}\n");
  read_line(rf);
  need(strstr(reply, "\"isError\":false") != NULL &&
       strstr(reply, "\"schema\":\"core-check-v1\"") != NULL, "mcp check_json ok");

  /* 4. check_json refuse */
  send_line(to_child[1],
      "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\","
      "\"params\":{\"name\":\"check_json\",\"arguments\":{\"file\":\"test/fixtures/bad/path_end.core\"}}}\n");
  read_line(rf);
  need(strstr(reply, "\"isError\":true") != NULL &&
       strstr(reply, "\"PATH_BOUNDARY\"") != NULL, "mcp check_json refuse");

  /* 5. fmt */
  send_line(to_child[1],
      "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\","
      "\"params\":{\"name\":\"fmt\",\"arguments\":{\"file\":\"test/fixtures/syntax.core\"}}}\n");
  read_line(rf);
  need(strstr(reply, "\"isError\":false") != NULL, "mcp fmt ok");

  /* 6. Modern server/discover */
  send_line(to_child[1],
      "{\"jsonrpc\":\"2.0\",\"id\":\"d1\",\"method\":\"server/discover\",\"params\":{"
      "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
      "\"io.modelcontextprotocol/clientCapabilities\":{}}}}\n");
  read_line(rf);
  need(strstr(reply, "\"supportedVersions\":[\"2026-07-28\",\"2025-11-25\"]") != NULL &&
       strstr(reply, "\"name\":\"lang-core\"") != NULL, "modern server/discover");

  close(to_child[1]);
  fclose(rf);
  while (waitpid(pid, &status, 0) < 0) need(errno == EINTR, "waitpid");
  need(WIFEXITED(status) && WEXITSTATUS(status) == 0, "mcp clean EOF exit");
  puts("mcp_test: initialize, tools/list, check_json, fmt, modern discover ok");
  return 0;
}
