CC          ?= cc
GGML_PREFIX ?= $(shell d=$$(brew --prefix ggml 2>/dev/null); [ -d "$$d/include" ] && echo "$$d" || echo /usr/local)
CFLAGS      ?= -std=c11 -O2 -Wall -Wextra -Werror -pedantic
CPPFLAGS    += -I$(GGML_PREFIX)/include
LDFLAGS     += -L$(GGML_PREFIX)/lib -Wl,-rpath,$(GGML_PREFIX)/lib
LDLIBS      ?= -lggml-base

.PHONY: all test clean

all: gguf_scan

gguf_scan: gguf_scan.c
	$(CC) $(CFLAGS) $(CPPFLAGS) $< $(LDFLAGS) $(LDLIBS) -o $@

test: gguf_scan tests/test_gguf_scan.c
	$(CC) $(CFLAGS) $(CPPFLAGS) tests/test_gguf_scan.c $(LDFLAGS) $(LDLIBS) -o tests/test_gguf_scan
	./tests/test_gguf_scan ./gguf_scan

clean:
	rm -f gguf_scan tests/test_gguf_scan
