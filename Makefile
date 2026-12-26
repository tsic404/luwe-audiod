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
	install -Dm755 target/release/luwe-audio-graph-observer $(DESTDIR)$(PREFIX)/bin/luwe-audio-graph-observer
	install -Dm755 target/release/luwe-audio-device-policy $(DESTDIR)$(PREFIX)/bin/luwe-audio-device-policy
	install -Dm644 packaging/systemd/luwe-audiod.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audiod.service
	install -Dm644 packaging/systemd/luwe-audio-graph-observer.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audio-graph-observer.service
	install -Dm644 packaging/systemd/luwe-audio-pipewire.service.d/20-luwe-graph-observer.conf \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audio-pipewire.service.d/20-luwe-graph-observer.conf
	install -Dm644 packaging/examples/audio-graph-producer.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-graph/producer.json.example
