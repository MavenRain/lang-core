# Reusable Makefile include for consumer *-lang repositories built on lang-core.
# Consumer Makefile sets:
#   LANG_CORE ?= ../lang-core
#   SRCS      ?= src/main.c
#   INCLUDE_NET ?= 0
# and includes $(LANG_CORE)/core.mk.

TCC ?= tcc
CFLAGS ?= -std=c99 -Wall -Werror
BUILD ?= build
LANG_CORE ?= ../lang-core

CORE_INC = -I$(LANG_CORE)/include -I$(LANG_CORE)/build/sqlite
CORE_LIBS = $(LANG_CORE)/build/libcore_surface.a \
            $(LANG_CORE)/build/libcore_zk.a \
            $(LANG_CORE)/build/libcore_store.a \
            $(LANG_CORE)/build/libcore_lang.a \
            $(LANG_CORE)/build/libsqlite3.a

ifeq ($(INCLUDE_NET),1)
CORE_INC += -I$(LANG_CORE)/include/core_net
CORE_LIBS += $(LANG_CORE)/build/libcore_net.a
endif

CORE_LDFLAGS = $(CORE_LIBS) -lpthread

.PHONY: core-libs

core-libs:
	$(MAKE) -C $(LANG_CORE) libs

# Serialize all archive targets through a single phony sub-make so `make -j`
# invokes `$(MAKE) -C $(LANG_CORE) libs` once (compatible with GNU Make 3.81+).
# The empty recipe forces Make to re-stat each archive after `core-libs` runs
# without relinking dependents when archive timestamps are unchanged.
$(CORE_LIBS): core-libs ;
