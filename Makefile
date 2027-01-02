ROCKS_LIB ?= /usr/lib/x86_64-linux-gnu
RUST_LINK_ARGS ?= -lstdc++ -lsnappy -lz -lbz2 -llz4 -lzstd -lxxhash
STRESS_ARGS ?=
.PHONY: all test clean
all: msl
libengine.a: engine.rs monitor42.rs scan40.rs storage9.rs poes.rs capacity39.rs
	rustc -L native=$(ROCKS_LIB) --edition=2021 --crate-type staticlib -C panic=abort -O -o $@ $<
msl: studio50.html mslvm/sample.json mslvm/templates/tokens.json $(wildcard mslvm/*.go internal/guard/*.go) ops40/schema.sql $(wildcard scan40/*.go *.go light6/*.go) networks/msl-mainnet.json go.mod libengine.a wallet.html command.html archive13.html security14.html ops12/observer.json validators.html economy.html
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
	rustc -L native=$(ROCKS_LIB) --edition=2021 -C link-args="$(RUST_LINK_ARGS)" -O stress.rs -o stress-run
	./stress-run $(STRESS_ARGS)

.PHONY: check13
check13: test
	go vet ./...
	go test ./sdk13
	./msl archive13 evidence | node sdk13/check.mjs
	node --check wallet5/web/wallet.js
	cd evm12 && go test ./... && go vet ./... && node connect.test.cjs
	@d=$$(mktemp -d); trap 'rm -rf "$$d"' EXIT; rustc --edition=2021 --test sdk13/amount.rs -o "$$d/test" && "$$d/test"
	sha256sum --quiet -c SHA256SUMS

.PHONY: explorer40
explorer40:
	CGO_ENABLED=0 go build -trimpath -o msl-scan ./cmd/scan40
