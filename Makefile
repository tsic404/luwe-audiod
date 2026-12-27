CARGO ?= cargo
PREFIX ?= /usr
DESTDIR ?=

.PHONY: build release test check fmt install

build:
	$(CARGO) build --locked

release:
	$(CARGO) build --release --locked

test:
	$(CARGO) test --locked

check:
	$(CARGO) fmt --check
	$(CARGO) clippy --all-targets --locked -- -D warnings

fmt:
	$(CARGO) fmt

install: release
	install -Dm755 target/release/luwe-audiod $(DESTDIR)$(PREFIX)/bin/luwe-audiod
	install -Dm644 packaging/systemd/luwe-audiod.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audiod.service
