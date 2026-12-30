# lang-core agent guide

## Repository Boundary

- `lang-core` holds domain-independent C99 infrastructure shared across consumer `*-lang` repositories.
- Do not add domain-specific syntax, model loaders, or application protocols into `lang-core`; express language extensions through `CoreConfig` (`include/core_config.h`) and `CoreDomain` (`include/core_domain.h`).
- Keep `vendor/sqlite-3540100.zip` pinned here so consumer repositories link `build/libsqlite3.a` and carry zero copies of SQLite.

## Verification Gates

- Fast loop (after every edit): `make check-fast` (builds with TinyCC `-std=c99 -Wall -Werror`, runs 16 C99 unit/integration binaries and `build/langc check --manifest test/fixtures/manifest.txt`).
- Optimized release lane: `make release` (builds `build/fast/lib*.a` and `build/langc-fast` with Clang `-O3 -flto -mcpu=native` for ~10x faster FRI/WHIR proving; keep TinyCC `make all` as the fast dev compiler).
- Release / pre-merge gate: `make check-full` (adds real FRI `LCF1` and recursive WHIR `LCW1` prove/verify + mutation refusal, plus Clang `-std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined`).
- Multi-step gates: prefer `gate-run --dir /Users/oobi/Documents/lang-core --make check-fast release check-full` over chaining shell commands.

## Authoring Conventions

- All library and test code is strict C99 (`-std=c99 -Wall -Werror` under TinyCC and `-Wall -Wextra -Werror` under Clang).
- All tooling scripts (such as `tools/new_lang.lang`) are authored in `errand-lang` using proof-driven development (write `Path` laws first, confirm RED, implement until GREEN, verify `langc fmt --check`).
- Never leave hardcoded product names or proof magic constants inside `src/`; read identity fields from `core_config()`.
