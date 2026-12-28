#ifndef LANGCORE_CLI_H
#define LANGCORE_CLI_H

#include "core_config.h"

/* Main CLI entry point for any language built on lang-core.
 * `core_cli` dispatches CLI commands without re-entering MCP transport. */
int core_cli_main(const CoreConfig *cfg, int argc, char **argv);
int core_cli(int argc, char **argv);
int mcp_serve(char *database);

#endif
