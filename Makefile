# make                     build
# sudo make install        install the binary, the capability and the service
# sudo make uninstall      remove them (the device list stays in /var/lib/netpulse)

PREFIX  ?= /usr/local
UNITDIR ?= /etc/systemd/system
BIN      = target/release/netpulse

# Whoever starts it may send raw packets. The other two only work for the service:
# "i" means that they have to be there already, and nobody else has them. Without
# that, a file with privileges of its own would lose those that systemd gives.
CAPS     = cap_net_raw+ep cap_sys_ptrace,cap_dac_read_search+ei

build:
	cargo build --release --locked

check:
	cargo fmt --check
	cargo clippy --all-targets --locked -- -D warnings
	cargo test --locked

# Does not build: cargo should not run as root.
install:
	@test -x $(BIN) || { echo "Run 'make' first, without sudo."; exit 1; }
	install -Dm755 $(BIN) $(DESTDIR)$(PREFIX)/bin/netpulse
	setcap '$(CAPS)' $(DESTDIR)$(PREFIX)/bin/netpulse
	install -d $(DESTDIR)$(UNITDIR)
	sed 's#/usr/local/bin#$(PREFIX)/bin#' netpulse.service > $(DESTDIR)$(UNITDIR)/netpulse.service
	chmod 644 $(DESTDIR)$(UNITDIR)/netpulse.service
	@echo "Installed. Start it with: sudo systemctl enable --now netpulse"

uninstall:
	-systemctl disable --now netpulse
	rm -f $(DESTDIR)$(PREFIX)/bin/netpulse $(DESTDIR)$(UNITDIR)/netpulse.service

.PHONY: build check install uninstall
