# lang-core

Shared C99 runtime, cubical and finite-quotient kernel, content-addressed SQLite store, zero-knowledge proof stack, stdio MCP server, and allocation-free networking libraries for new languages.

## Libraries

Running `make all` compiles six static libraries under `build/` plus a reference `build/langc` binary:

| Archive | Contents |
|---|---|
| `build/libsqlite3.a` | Single pinned SQLite 3.54.1 amalgamation (`vendor/sqlite-3540100.zip`), shared across all consumer repos. |
| `build/libcore_lang.a` | Lexer, parser, canonical formatter, Dedekind cubical NbE checker (`Path`/`PathP`, `Tw[2]`, `Equiv`, `Glue`, `ua`, `Trunc`, `squash`), F1 cell/cocell quotients, reference `run` tracer, `CoreConfig`, SHA3-256, and universal circuit recorder. |
| `build/libcore_store.a` | SQLite + SHA3-256 Merkle DAG codebase store (`add`, `update`, `affected`, `rename`, `export`, `query` across all 8 query forms) with atomic `publish_checked`. |
| `build/libcore_zk.a` | Goldilocks field, Poseidon2, AIR + LogUp, masked binary FRI (`LCF1`), and recursive WHIR (`LCW1`) prover/verifier plus `prove`/`verify` CLI. |
| `build/libcore_surface.a` | Reusable `core_cli_main()` (including single-process `check --manifest`), plus TinyCC-compatible stdio JSON-RPC MCP server (`2026-07-28` and `2025-11-25`). |
| `build/libcore_net.a` | Allocation-free RFC 9293 TCP state/segment/ring/flow engines and RFC 9112 HTTP/1.1 framing parser. Solo5 link, IPv4, wire, and ARM64 sources remain in `src/net/` for unikernel builds. |

## Build and Verification

```sh
make all         # Build all 6 static archives + reference build/langc (~2s with TinyCC)
make release     # Build Clang -O3 -flto -mcpu=native archives (build/fast/) + build/langc-fast (~10x faster ZK prover)
make check-fast  # Run 16 C99 unit/integration tests + batch fixture manifest (~4.5s)
make check-full  # Adds real FRI + recursive WHIR prove/verify + Clang -Wall -Wextra -Werror ASan/UBSan
```

## Creating a Consumer Language

New cubical, store, ZK, MCP, or networking languages should standardize on `lang-core` rather than copying compiler, SQLite, or `kit.lang` sources into each repository. Scaffold a new consumer repository with the proof-driven `errand-lang` tool:

```sh
langc run tools/new_lang.lang main demo /path/to/demo-lang /Users/oobi/Documents/lang-core
make -C /path/to/demo-lang check-fast
make -C /path/to/demo-lang release
```

Consumer languages set `CoreConfig` (unique language name, SQLite `application_id`, schema strings, proof domain labels, and 4-byte proof magics) and optionally implement `CoreDomain` (`include/core_domain.h`) to register custom bracketed syntax, typing/normalization rules, concrete observations, and ZK circuit gates without duplicating any compiler, store, ZK, or MCP code.

Scaffolded repositories intentionally omit `.github/FUNDING.yml` so they inherit the account-wide `MavenRain/.github/FUNDING.yml` once sponsorships are enabled via GitHub repository settings or GraphQL.

## License

Dual-licensed under MIT (`LICENSE-MIT`) and Apache-2.0 (`LICENSE-APACHE`).
