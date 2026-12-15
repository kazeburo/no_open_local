CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu99
CPPFLAGS ?=
LDFLAGS ?=
PREFIX ?= /usr/local
DOCKER ?= docker
DOCKER_TEST_IMAGE ?= no-open-local-dev

LIBRARY = libno_open_local.so
TEST_BINARY = build/connect_local_test

.PHONY: all test clean install uninstall docker-test

all: $(LIBRARY)

test: $(LIBRARY) $(TEST_BINARY)
	./no-open-local ./$(TEST_BINARY)
	./no-open-local --deny-cidrs 198.51.100.0/24 ./$(TEST_BINARY) 198.51.100.42
	NO_OPEN_LOCAL_DENY_CIDRS=198.51.101.0/24 ./no-open-local --deny-cidrs 2606:4700:4700::/48 ./$(TEST_BINARY) 2606:4700:4700::1111

$(LIBRARY): no_open_local.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -fPIC -shared -o $@ $< $(LDFLAGS) -ldl

$(TEST_BINARY): tests/connect_local.c
	mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $< $(LDFLAGS)

install: $(LIBRARY)
	install -d $(DESTDIR)$(PREFIX)/lib $(DESTDIR)$(PREFIX)/bin
	install -m 0755 $(LIBRARY) $(DESTDIR)$(PREFIX)/lib/$(LIBRARY)
	install -m 0755 no-open-local $(DESTDIR)$(PREFIX)/bin/no-open-local

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/lib/$(LIBRARY) $(DESTDIR)$(PREFIX)/bin/no-open-local

docker-test:
	$(DOCKER) build -t $(DOCKER_TEST_IMAGE) .
	$(DOCKER) run --rm -v "$(CURDIR):/work" -w /work $(DOCKER_TEST_IMAGE) \
		make clean test

clean:
	rm -f $(LIBRARY)
	rm -rf build
