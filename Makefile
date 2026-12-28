# lang-core: shared C99 compiler, cubical kernel, store, ZK, MCP, and net libraries.
TCC ?= tcc
TCC_AR ?= $(TCC) -ar
CLANG ?= clang
CFLAGS ?= -std=c99 -Wall -Werror
CLANG_CFLAGS = -std=c99 -Wall -Wextra -Werror -Wno-unused-parameter -O1 -g -fsanitize=address,undefined

BUILD = build
OBJ = $(BUILD)/obj
SQLDIR = $(BUILD)/sqlite
SQLITE_OBJ = $(SQLDIR)/sqlite3.o
SQLFLAGS = -DSQLITE_THREADSAFE=0 -DSQLITE_OMIT_LOAD_EXTENSION -DSQLITE_DQS=0 \
           -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_DISABLE_INTRINSIC -DSQLITE_WITHOUT_ZONEMALLOC

INC = -Iinclude -I$(SQLDIR)
HEADERS = $(wildcard include/*.h include/core_net/*.h)

LANG_SRCS = src/front/lex.c src/front/parse.c src/front/fmt.c \
            src/cubical/check.c src/cubical/value.c src/cubical/face.c \
            src/cubical/kan.c src/cubical/cubical.c src/cubical/equiv.c \
            src/cubical/glue.c src/cubical/monoid.c src/cubical/finite.c \
            src/cubical/data.c src/cubical/run.c \
            src/store/config.c src/store/sha3.c src/zk/circuit.c

STORE_SRCS = src/store/store.c src/store/graph.c src/store/views.c

ZK_SRCS = src/zk/field.c src/zk/poseidon.c src/zk/polynomial.c \
          src/zk/commitment.c src/zk/air.c src/zk/fri.c src/zk/parallel.c \
          src/zk/protocol.c src/zk/inner.c src/zk/inner_tree.c \
          src/zk/recursive.c src/zk/sumcheck.c src/zk/whir_tree.c \
          src/zk/whir.c src/zk/proof_cli.c

SURFACE_SRCS = src/surface/cli.c src/surface/mcp.c src/surface/mcp_io.c \
               src/surface/mcp_json.c src/surface/mcp_tools.c

NET_SRCS = src/net/tcp_ring.c src/net/tcp_state.c \
           src/net/tcp_segment.c src/net/tcp_flow.c src/net/http.c

LANG_OBJS = $(patsubst src/%.c,$(OBJ)/%.o,$(LANG_SRCS))
STORE_OBJS = $(patsubst src/%.c,$(OBJ)/%.o,$(STORE_SRCS))
ZK_OBJS = $(patsubst src/%.c,$(OBJ)/%.o,$(ZK_SRCS))
SURFACE_OBJS = $(patsubst src/%.c,$(OBJ)/%.o,$(SURFACE_SRCS))
NET_OBJS = $(patsubst src/%.c,$(OBJ)/%.o,$(NET_SRCS))

LIBS = $(BUILD)/libsqlite3.a $(BUILD)/libcore_lang.a $(BUILD)/libcore_store.a \
       $(BUILD)/libcore_zk.a $(BUILD)/libcore_surface.a $(BUILD)/libcore_net.a

CORE_LINK = $(BUILD)/libcore_surface.a $(BUILD)/libcore_zk.a $(BUILD)/libcore_store.a \
            $(BUILD)/libcore_lang.a $(BUILD)/libsqlite3.a -lpthread

.PHONY: all libs check check-fast check-full check-clang clean

all: libs $(BUILD)/langc

libs: $(LIBS)

$(BUILD) $(SQLDIR) $(OBJ)/front $(OBJ)/cubical $(OBJ)/store $(OBJ)/zk $(OBJ)/surface $(OBJ)/net $(BUILD)/test $(BUILD)/test/net:
	mkdir -p $@

$(SQLDIR)/sqlite3.c $(SQLDIR)/sqlite3.h: vendor/sqlite-3540100.zip | $(SQLDIR)
	unzip -oq $< $(notdir $@) -d $(SQLDIR)
	touch $@

$(SQLITE_OBJ): $(SQLDIR)/sqlite3.c $(SQLDIR)/sqlite3.h Makefile
	$(TCC) $(CFLAGS) $(SQLFLAGS) -c -o $@ $<

$(BUILD)/libsqlite3.a: $(SQLITE_OBJ)
	rm -f $@
	$(TCC_AR) rcs $@ $<

$(OBJ)/net/%.o: src/net/%.c $(HEADERS) Makefile | $(OBJ)/net
	$(TCC) $(CFLAGS) $(INC) -Iinclude/core_net -c -o $@ $<

$(OBJ)/%.o: src/%.c $(HEADERS) $(SQLDIR)/sqlite3.h Makefile | $(OBJ)/front $(OBJ)/cubical $(OBJ)/store $(OBJ)/zk $(OBJ)/surface $(OBJ)/net
	$(TCC) $(CFLAGS) $(INC) -c -o $@ $<

$(BUILD)/libcore_lang.a: $(LANG_OBJS)
	rm -f $@
	$(TCC_AR) rcs $@ $(LANG_OBJS)

$(BUILD)/libcore_store.a: $(STORE_OBJS)
	rm -f $@
	$(TCC_AR) rcs $@ $(STORE_OBJS)

$(BUILD)/libcore_zk.a: $(ZK_OBJS)
	rm -f $@
	$(TCC_AR) rcs $@ $(ZK_OBJS)

$(BUILD)/libcore_surface.a: $(SURFACE_OBJS)
	rm -f $@
	$(TCC_AR) rcs $@ $(SURFACE_OBJS)

$(BUILD)/libcore_net.a: $(NET_OBJS)
	rm -f $@
	$(TCC_AR) rcs $@ $(NET_OBJS)

$(BUILD)/langc: src/main.c $(LIBS) $(HEADERS) Makefile
	$(TCC) $(CFLAGS) $(INC) -o $@ src/main.c $(CORE_LINK)

# Unit tests (fast tier)
$(BUILD)/test/sha3: test/sha3.c $(BUILD)/libcore_lang.a | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/libcore_lang.a

$(BUILD)/test/field: test/field.c $(BUILD)/libcore_zk.a $(BUILD)/libcore_lang.a | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/libcore_zk.a $(BUILD)/libcore_lang.a

$(BUILD)/test/poseidon: test/poseidon.c $(BUILD)/libcore_zk.a $(BUILD)/libcore_lang.a | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/libcore_zk.a $(BUILD)/libcore_lang.a

$(BUILD)/test/sumcheck: test/sumcheck.c $(BUILD)/libcore_zk.a $(BUILD)/libcore_lang.a | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/libcore_zk.a $(BUILD)/libcore_lang.a -lpthread

$(BUILD)/test/ast: test/ast.c $(BUILD)/libcore_lang.a | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/libcore_lang.a

$(BUILD)/test/face: test/face.c $(BUILD)/libcore_lang.a | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/libcore_lang.a

$(BUILD)/test/finite: test/finite.c $(BUILD)/libcore_lang.a | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/libcore_lang.a

$(BUILD)/test/cubical: test/cubical.c $(BUILD)/libcore_lang.a | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(BUILD)/libcore_lang.a

$(BUILD)/test/net/wire: test/net/wire.c test/net/device.h test/net/fake/solo5.h $(HEADERS) | $(BUILD)/test/net
	$(TCC) $(CFLAGS) $(INC) -Iinclude/core_net -Itest/net -Itest/net/fake -o $@ $< $(BUILD)/libcore_lang.a

$(BUILD)/test/net/%: test/net/%.c $(BUILD)/libcore_net.a $(BUILD)/libcore_lang.a | $(BUILD)/test/net
	$(TCC) $(CFLAGS) $(INC) -Iinclude/core_net -o $@ $< $(BUILD)/libcore_net.a $(BUILD)/libcore_lang.a

$(BUILD)/test/domain_hook: test/domain_hook_test.c $(LIBS) | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -o $@ $< $(CORE_LINK)

$(BUILD)/test/store_test: test/store_test.c $(LIBS) | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -DTEST_BUILD='"$(abspath $(BUILD))"' -o $@ $< $(CORE_LINK)

$(BUILD)/test/mcp_test: test/mcp_test.c $(LIBS) | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -DTEST_BUILD='"$(abspath $(BUILD))"' -DTEST_ROOT='"$(CURDIR)"' -o $@ $< $(CORE_LINK)

$(BUILD)/test/zk_test: test/zk_test.c $(LIBS) | $(BUILD)/test
	$(TCC) $(CFLAGS) $(INC) -DTEST_BUILD='"$(abspath $(BUILD))"' -o $@ $< $(CORE_LINK)

FAST_BINS = $(BUILD)/test/sha3 $(BUILD)/test/field $(BUILD)/test/poseidon \
            $(BUILD)/test/sumcheck $(BUILD)/test/ast $(BUILD)/test/face \
            $(BUILD)/test/finite $(BUILD)/test/cubical \
            $(BUILD)/test/net/ring $(BUILD)/test/net/tcp_stack_test $(BUILD)/test/net/wire \
            $(BUILD)/test/net/flow $(BUILD)/test/net/http \
            $(BUILD)/test/domain_hook $(BUILD)/test/store_test $(BUILD)/test/mcp_test

check: check-fast

check-fast: $(BUILD)/langc $(FAST_BINS)
	$(BUILD)/test/sha3
	$(BUILD)/test/field
	$(BUILD)/test/poseidon
	$(BUILD)/test/sumcheck
	$(BUILD)/test/ast
	$(BUILD)/test/face
	$(BUILD)/test/finite
	$(BUILD)/test/cubical
	$(BUILD)/test/net/ring
	$(BUILD)/test/net/tcp_stack_test
	$(BUILD)/test/net/wire
	$(BUILD)/test/net/flow
	$(BUILD)/test/net/http
	$(BUILD)/test/domain_hook
	$(BUILD)/test/store_test
	$(BUILD)/test/mcp_test
	$(BUILD)/langc check --manifest test/fixtures/manifest.txt

check-clang: $(SQLDIR)/sqlite3.c $(SQLDIR)/sqlite3.h | $(BUILD)/test
	$(CLANG) -std=c99 -w $(SQLFLAGS) -c -o $(BUILD)/test/sqlite3_clang.o $(SQLDIR)/sqlite3.c
	$(CLANG) $(CLANG_CFLAGS) $(INC) -o $(BUILD)/test/langc_asan \
		src/main.c $(LANG_SRCS) $(STORE_SRCS) $(ZK_SRCS) $(SURFACE_SRCS) \
		$(BUILD)/test/sqlite3_clang.o -lpthread
	$(CLANG) $(CLANG_CFLAGS) $(INC) -Iinclude/core_net -o $(BUILD)/test/net_http_asan \
		test/net/http.c $(NET_SRCS) src/store/sha3.c
	$(BUILD)/test/langc_asan check --manifest test/fixtures/manifest.txt
	$(BUILD)/test/net_http_asan

check-full: check-fast $(BUILD)/test/zk_test check-clang
	$(BUILD)/test/zk_test

clean:
	rm -rf $(BUILD)
