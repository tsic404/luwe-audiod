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
	install -Dm755 target/release/luwe-audio-mic-gate $(DESTDIR)$(PREFIX)/bin/luwe-audio-mic-gate
	install -Dm755 target/release/luwe-audio-mic-gate-watch $(DESTDIR)$(PREFIX)/bin/luwe-audio-mic-gate-watch
	install -Dm755 target/release/luwe-audio-grant-authority $(DESTDIR)$(PREFIX)/bin/luwe-audio-grant-authority
	install -Dm755 target/release/luwe-audio-graph-registrar $(DESTDIR)$(PREFIX)/bin/luwe-audio-graph-registrar
	install -Dm755 target/release/luwe-audio-graph-change $(DESTDIR)$(PREFIX)/bin/luwe-audio-graph-change
	install -Dm644 packaging/systemd/luwe-audiod.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audiod.service
	install -Dm644 packaging/systemd/luwe-audio-graph-observer.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audio-graph-observer.service
	install -Dm644 packaging/systemd/luwe-audio-pipewire.service.d/20-luwe-graph-observer.conf \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audio-pipewire.service.d/20-luwe-graph-observer.conf
	install -Dm644 packaging/systemd/luwe-audio-mic-gate.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audio-mic-gate.service
	install -Dm644 packaging/systemd/luwe-audio-grant-authority.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audio-grant-authority.service
	install -Dm644 packaging/systemd/luwe-audio-graph-registrar.service \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audio-graph-registrar.service
	install -Dm644 packaging/systemd/luwe-audio-wireplumber.service.d/20-luwe-graph-registrar.conf \
		$(DESTDIR)$(PREFIX)/lib/systemd/system/luwe-audio-wireplumber.service.d/20-luwe-graph-registrar.conf
	install -Dm644 packaging/sysusers.d/luwe-audio-mic-gate.conf \
		$(DESTDIR)$(PREFIX)/lib/sysusers.d/luwe-audio-mic-gate.conf
	install -Dm644 packaging/sysusers.d/luwe-audio-grant-authority.conf \
		$(DESTDIR)$(PREFIX)/lib/sysusers.d/luwe-audio-grant-authority.conf
	install -Dm644 packaging/sysusers.d/luwe-audio-graph-registrar.conf \
		$(DESTDIR)$(PREFIX)/lib/sysusers.d/luwe-audio-graph-registrar.conf
	install -Dm644 packaging/examples/audio-mic-gate.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-mic-gate/deployment.json.example
	install -Dm644 packaging/examples/audio-grant-authority.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-grant/authority.json.example
	install -Dm644 packaging/examples/audio-device-grants.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-grant/device-grants.json.example
	install -Dm644 packaging/examples/audio-grant-catalog.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-grant/catalog.json.example
	install -Dm644 packaging/examples/audio-graph-registrar.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-graph/registrar.json.example
	install -Dm644 packaging/examples/audio-graph-producer.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-graph/producer.json.example
	install -Dm644 packaging/examples/audio-graph-authorization.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-graph/authorization.json.example
	install -Dm644 packaging/examples/audio-graph-bindings.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-graph/bindings.json.example
	install -Dm644 packaging/examples/audio-proven-bindings.json \
		$(DESTDIR)$(PREFIX)/share/luwe/audio-graph/proven-bindings.json.example
	install -Dm644 packaging/tmpfiles.d/luwe-audiod.conf \
		$(DESTDIR)$(PREFIX)/lib/tmpfiles.d/luwe-audiod.conf
