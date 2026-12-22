CARGO ?= cargo
PREFIX ?= /usr
DESTDIR ?=
SYSTEMD_DIR ?= $(PREFIX)/lib/systemd/system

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
	install -Dm755 ../target/release/luwe-audio-supervisor \
		$(DESTDIR)$(PREFIX)/bin/luwe-audio-supervisor
	install -Dm644 ../packaging/systemd/luwe-audio-supervisor.service \
		$(DESTDIR)$(SYSTEMD_DIR)/luwe-audio-supervisor.service
	install -Dm644 ../packaging/systemd/luwe-audio.slice \
		$(DESTDIR)$(SYSTEMD_DIR)/luwe-audio.slice
	install -Dm644 ../packaging/systemd/luwe-audio-group.target \
		$(DESTDIR)$(SYSTEMD_DIR)/luwe-audio-group.target
	install -Dm644 ../packaging/systemd/luwe-audio-pipewire.service \
		$(DESTDIR)$(SYSTEMD_DIR)/luwe-audio-pipewire.service
	install -Dm644 ../packaging/systemd/luwe-audio-wireplumber.service \
		$(DESTDIR)$(SYSTEMD_DIR)/luwe-audio-wireplumber.service
	install -Dm644 ../packaging/systemd/luwe-audiod.service.d/10-luwe-audio-managed.conf \
		$(DESTDIR)$(SYSTEMD_DIR)/luwe-audiod.service.d/10-luwe-audio-managed.conf
