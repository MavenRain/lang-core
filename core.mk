# Reusable Makefile include for consumer *-lang repositories built on lang-core.
# Consumer Makefile sets:
#   LANG_CORE ?= ../lang-core
#   SRCS      ?= src/main.c
#   INCLUDE_NET ?= 0
# and includes $(LANG_CORE)/core.mk.

TCC ?= tcc
CLANG ?= clang
CFLAGS ?= -std=c99 -Wall -Werror
CLANG_FAST_CFLAGS ?= -std=c99 -Wall -Werror -O3 -flto -mcpu=native
BUILD ?= build
LANG_CORE ?= ../lang-core

CORE_INC = -I$(LANG_CORE)/include -I$(LANG_CORE)/build/sqlite
CORE_LIBS = $(LANG_CORE)/build/libcore_surface.a \
            $(LANG_CORE)/build/libcore_zk.a \
            $(LANG_CORE)/build/libcore_store.a \
            $(LANG_CORE)/build/libcore_lang.a \
            $(LANG_CORE)/build/libsqlite3.a

CORE_FAST_LIBS = $(LANG_CORE)/build/fast/libcore_surface.a \
                 $(LANG_CORE)/build/fast/libcore_zk.a \
                 $(LANG_CORE)/build/fast/libcore_store.a \
                 $(LANG_CORE)/build/fast/libcore_lang.a \
                 $(LANG_CORE)/build/fast/libsqlite3.a

ifeq ($(INCLUDE_NET),1)
CORE_INC += -I$(LANG_CORE)/include/core_net
CORE_LIBS += $(LANG_CORE)/build/libcore_net.a
CORE_FAST_LIBS += $(LANG_CORE)/build/fast/libcore_net.a
endif

CORE_LDFLAGS = $(CORE_LIBS) -lpthread
CORE_FAST_LDFLAGS = $(CORE_FAST_LIBS) -lpthread

.PHONY: core-libs core-fast-libs

core-libs:
	$(MAKE) -C $(LANG_CORE) libs

core-fast-libs:
	$(MAKE) -C $(LANG_CORE) fast-libs

# Serialize all archive targets through a single phony sub-make so `make -j`
# invokes `$(MAKE) -C $(LANG_CORE) libs` once (compatible with GNU Make 3.81+).
# The empty recipe forces Make to re-stat each archive after `core-libs` runs
# without relinking dependents when archive timestamps are unchanged.
$(CORE_LIBS): core-libs ;
$(CORE_FAST_LIBS): core-fast-libs ;
