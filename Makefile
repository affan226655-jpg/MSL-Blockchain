ROCKS_LIB ?= /usr/lib/x86_64-linux-gnu
.PHONY: all test clean
all: msl
libengine.a: engine.rs storage9.rs
	rustc -L native=$(ROCKS_LIB) --edition=2021 --crate-type staticlib -C panic=abort -O -o $@ $<
msl: $(wildcard *.go light6/*.go) networks/msl-mainnet.json go.mod libengine.a wallet.html command.html validators.html economy.html
	CGO_ENABLED=1 go build -buildvcs=false -trimpath -o $@ .
test: all
	rustc --edition=2021 --test engine.rs -o engine-tests
	./engine-tests
	CGO_ENABLED=1 go test -count=1 -v .
clean:
	rm -f msl libengine.a engine-tests

.PHONY: install-user
install-user: all
	install -Dm755 msl "$(HOME)/.local/bin/msl"
	install -Dm644 msl@.service "$(HOME)/.config/systemd/user/msl@.service"
	install -d -m700 "$(HOME)/.local/share/msl"

.PHONY: stress
stress: engine.rs stress.rs
	rustc --edition=2021 -O stress.rs -o stress-run
	./stress-run
