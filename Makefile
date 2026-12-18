# Makefile for Apteryx
#
# Unit Tests (make test FILTER): e.g make test Alfred
# Requires GLib, Lua, Jansson and libXML2.
# sudo apt-get install libglib2.0-dev liblua5.2-dev libxml2-dev libcunit1-dev libjansson-dev
#
# TEST_WRAPPER="G_SLICE=always-malloc valgrind --leak-check=full" make test
# TEST_WRAPPER="gdb --args" make test
#

ifneq ($(V),1)
	Q=@
endif

DESTDIR?=./
PREFIX?=/usr/
CC:=$(CROSS_COMPILE)gcc
LD:=$(CROSS_COMPILE)ld
PKG_CONFIG ?= pkg-config
APTERYX_PATH ?= "../apteryx"
APTERYX_XML_PATH ?= "../apteryx-xml"

CFLAGS := $(CFLAGS) -g -O2
EXTRA_CFLAGS += -Wall -Wno-comment -std=c99 -D_GNU_SOURCE -fPIC
EXTRA_CFLAGS += -I. $(shell $(PKG_CONFIG) --cflags glib-2.0)
EXTRA_LDFLAGS += $(shell $(PKG_CONFIG) --libs glib-2.0) -lpthread
ifndef APTERYX_PATH
EXTRA_CFLAGS += $(shell $(PKG_CONFIG) --cflags apteryx)
EXTRA_LDFLAGS += $(shell $(PKG_CONFIG) --libs apteryx)
else
EXTRA_CFLAGS += -I$(APTERYX_PATH)
EXTRA_LDFLAGS += -L$(APTERYX_PATH) -lapteryx
endif
ifdef APTERYX_XML_PATH
EXTRA_CFLAGS += -I$(APTERYX_XML_PATH)
EXTRA_LDFLAGS += -L$(APTERYX_XML_PATH)
endif
LUAVERSION := $(shell $(PKG_CONFIG) --exists lua5.3 && echo lua5.3 ||\
	($(PKG_CONFIG) --exists lua5.2 && echo lua5.2 ||\
	($(PKG_CONFIG) --exists lua && echo lua ||\
	echo none)))
EXTRA_CFLAGS += -DHAVE_LUA $(shell $(PKG_CONFIG) --cflags $(LUAVERSION))
EXTRA_LDFLAGS += $(shell $(PKG_CONFIG) --libs $(LUAVERSION)) -ldl
EXTRA_CFLAGS += -DHAVE_LIBXML2 $(shell $(PKG_CONFIG) --cflags libxml-2.0)
EXTRA_LDFLAGS += $(shell $(PKG_CONFIG) --libs libxml-2.0)
EXTRA_CFLAGS += -DHAVE_LIBJANSSON $(shell $(PKG_CONFIG) --cflags jansson)
EXTRA_LDFLAGS += $(shell $(PKG_CONFIG) --libs jansson)
EXTRA_LDFLAGS += $(shell $(PKG_CONFIG) --libs cunit)

# apteryx-saver needs apteryx-xml. Use HAVE_APTERYX_XML=no to build without it.
HAVE_APTERYX_XML ?= yes
PROGRAMS = alfred apteryx-sync recorder
ifeq ($(HAVE_APTERYX_XML),yes)
PROGRAMS += apteryx-saver
endif

all: $(PROGRAMS)

%.o: %.c
	@echo "Compiling "$<""
	$(Q)$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -c $< -o $@

recorder: recorder.o
	@echo "Building $@"
	$(Q)$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -o $@ $^ $(EXTRA_LDFLAGS)

apteryx-saver: saver.o
	@echo "Building $@"
	$(Q)$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -o $@ $^ $(EXTRA_LDFLAGS) -lapteryx-schema

apteryx-sync: syncer.c
	@echo "Building $@"
	$(Q)$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -o $@ $< $(EXTRA_LDFLAGS)

alfred: alfred.c callbacks.c
	@echo "Building $@"
	$(Q)$(CC) $(CFLAGS) $(EXTRA_CFLAGS) -o $@ $^ $(EXTRA_LDFLAGS)

apteryxd = \
	if test -e /tmp/apteryxd.pid; then \
		kill -TERM `cat /tmp/apteryxd.pid` && sleep 0.1; \
	fi; \
	rm -f /tmp/apteryxd.pid; \
	rm -f /tmp/apteryxd.run; \
	LD_LIBRARY_PATH=$(LD_LIBRARY_PATH):./:$(APTERYX_PATH) $(APTERYX_PATH)/apteryxd -b -p /tmp/apteryxd.pid -r /tmp/apteryxd.run && sleep 0.1; \
	LD_LIBRARY_PATH=$(LD_LIBRARY_PATH):./:$(APTERYX_PATH):$(APTERYX_XML_PATH) $(TEST_WRAPPER) ./$(1); \
	kill -TERM `cat /tmp/apteryxd.pid`;


# Nothing added for recorder yet....
test: alfred apteryx-saver
	@echo "Running unit test: alfred"
	$(Q)$(call apteryxd,alfred -u)
	$(Q)rm -f alfred_test.xml alfred_test.map alfred_test.lua
	@echo "Running unit test: saver"
	$(Q)$(call apteryxd,apteryx-saver -u)
	$(Q)rm -f saver_test.cfg
	@echo "Tests have been run!"

install: all
	@install -d $(DESTDIR)/$(PREFIX)/bin
	@install -D recorder $(DESTDIR)/$(PREFIX)/bin/
	@install -D apteryx-sync $(DESTDIR)/$(PREFIX)/bin/
	@install -D alfred $(DESTDIR)/$(PREFIX)/bin/
ifeq ($(HAVE_APTERYX_XML),yes)
	@install -D apteryx-saver $(DESTDIR)/$(PREFIX)/bin/
endif
	@install -d $(DESTDIR)/$(PREFIX)/include
	@install -D apteryx_sync.h $(DESTDIR)/$(PREFIX)/include/

clean:
	@echo "Cleaning..."
	$(Q)rm -f apteryx-sync alfred saver recorder *.o

.PHONY: all clean
