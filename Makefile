BINARY := sula-bio
BINDIR ?= $(HOME)/.local/bin
TAG := $(shell git describe --tags --exact-match 2>/dev/null)
SHA := $(shell git rev-parse --short HEAD 2>/dev/null || echo "nogit")
DIRTY := $(shell git status --porcelain --untracked-files=no 2>/dev/null | grep -q . && echo "-dirty")
VERSION ?= $(if $(TAG),$(TAG)$(DIRTY),1.0.0-dev+$(SHA)$(DIRTY))
RELEASE_SEQ ?= 0
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.releaseSeq=$(RELEASE_SEQ)
DIST_DIR := dist
FUZZTIME ?= 15s
REPRO_VERSION ?= 1.2.0
REPRO_SEQ ?= 13

# All 10 Standard 1.0 CGO_ENABLED=0 release targets (T1 + T2 + T3).
PLATFORMS := \
	darwin/arm64 \
	darwin/amd64 \
	linux/amd64 \
	linux/arm64 \
	linux/riscv64 \
	windows/amd64 \
	windows/arm64 \
	freebsd/amd64 \
	openbsd/amd64 \
	netbsd/amd64

# T1 + T2 platforms vetted on every static analysis pass.
VET_PLATFORMS := \
	darwin/arm64 \
	darwin/amd64 \
	linux/amd64 \
	linux/arm64 \
	windows/amd64 \
	windows/arm64 \
	freebsd/amd64

REPRO_PLATFORMS := \
	darwin/arm64 \
	linux/amd64 \
	windows/amd64

.PHONY: all build build-all install test vet vectors fuzz-smoke repro-check sbom release verify-release verify-release-sync clean

all: test build

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -buildvcs=true -ldflags="$(LDFLAGS)" -o bin/$(BINARY) ./cmd/sula-bio

build-all:
	@rm -rf $(DIST_DIR)
	@mkdir -p $(DIST_DIR)
	@for plat in $(PLATFORMS); do \
		os=$${plat%/*}; arch=$${plat#*/}; \
		ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out="$(DIST_DIR)/$(BINARY)-$${os}-$${arch}$${ext}"; \
		echo "Building $$out ..."; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -buildvcs=true -ldflags="$(LDFLAGS)" -o "$$out" ./cmd/sula-bio || exit 1; \
	done
	@(cd $(DIST_DIR) && if command -v shasum >/dev/null 2>&1; then shasum -a 256 $(BINARY)-* > SHA256SUMS; else sha256sum $(BINARY)-* > SHA256SUMS; fi)
	@cat $(DIST_DIR)/SHA256SUMS

install: build
	@mkdir -p "$(BINDIR)"
	install -m 0755 bin/$(BINARY) "$(BINDIR)/$(BINARY)"

test:
	go test -count=1 -race ./...

# Static analysis for T1 + T2 targets (production and fault-injection builds).
vet:
	@for plat in $(VET_PLATFORMS); do \
		os=$${plat%/*}; arch=$${plat#*/}; \
		echo "go vet $$os/$$arch"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go vet ./... || exit 1; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go vet -tags=faultinject ./internal/store ./internal/bio ./internal/doctor || exit 1; \
	done

# Dual-verifier conformance gate: Go Standard 1.0 vector suite + independent Python Reader-L1 verifier.
vectors:
	@lines=$$(wc -l < verifiers/python/sbverify.py | tr -d '[:space:]'); \
	echo "verifiers/python/sbverify.py: $$lines lines (limit <= 650)"; \
	test "$$lines" -le 650
	python3 verifiers/python/sbverify.py --vectors spec/vectors
	go test -count=1 -v -run '^TestSpecVectors' ./internal/bio

# Smoke-fuzz all untrusted parser boundaries.
fuzz-smoke:
	go test -run='^$$' -fuzz='^FuzzParseEntryV4Frontmatter$$' -fuzztime=$(FUZZTIME) ./internal/bio
	go test -run='^$$' -fuzz='^FuzzNDJSONTransportAndMCPRequest$$' -fuzztime=$(FUZZTIME) ./internal/mcp
	go test -run='^$$' -fuzz='^FuzzParseURIsAndRelPaths$$' -fuzztime=$(FUZZTIME) ./internal/store
	go test -run='^$$' -fuzz='^FuzzTurnV1AndOTLP$$' -fuzztime=$(FUZZTIME) ./internal/capture
	go test -run='^$$' -fuzz='^FuzzDeclarativeAdapterDescriptor$$' -fuzztime=$(FUZZTIME) ./internal/capture
	go test -run='^$$' -fuzz='^FuzzVerifySSHSIG$$' -fuzztime=$(FUZZTIME) ./internal/trust

# Double clean reproducible build gate: asserts byte-identical SHA-256 across distinct temp paths.
repro-check:
	@tmp1=$$(mktemp -d); tmp2=$$(mktemp -d); \
	trap 'rm -rf "$$tmp1" "$$tmp2"' EXIT; \
	repro_ld="-s -w -X main.version=$(REPRO_VERSION) -X main.releaseSeq=$(REPRO_SEQ)"; \
	for plat in $(REPRO_PLATFORMS); do \
		os=$${plat%/*}; arch=$${plat#*/}; \
		ext=""; \
		if [ "$$os" = "windows" ]; then ext=".exe"; fi; \
		out1="$$tmp1/$(BINARY)-$${os}-$${arch}$${ext}"; \
		out2="$$tmp2/$(BINARY)-$${os}-$${arch}$${ext}"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -a -trimpath -buildvcs=true -ldflags="$$repro_ld" -o "$$out1" ./cmd/sula-bio || exit 1; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -a -trimpath -buildvcs=true -ldflags="$$repro_ld" -o "$$out2" ./cmd/sula-bio || exit 1; \
		if command -v shasum >/dev/null 2>&1; then \
			h1=$$(shasum -a 256 "$$out1" | awk '{print $$1}'); \
			h2=$$(shasum -a 256 "$$out2" | awk '{print $$1}'); \
		else \
			h1=$$(sha256sum "$$out1" | awk '{print $$1}'); \
			h2=$$(sha256sum "$$out2" | awk '{print $$1}'); \
		fi; \
		echo "repro $$os/$$arch: $$h1 == $$h2"; \
		if [ "$$h1" != "$$h2" ]; then \
			echo "ERROR: non-reproducible build for $$os/$$arch" >&2; \
			exit 1; \
		fi; \
	done

# Emit embedded Go buildinfo SBOM and assert zero third-party module dependencies.
sbom: build
	@go version -m bin/$(BINARY)
	@if go version -m bin/$(BINARY) | grep -E '^[[:space:]]+dep[[:space:]]+'; then \
		echo "ERROR: unexpected third-party dependency in SBOM" >&2; \
		exit 1; \
	fi
	@echo "SBOM verified: 0 external module dependencies."

release: build-all verify-release

verify-release:
	SULA_BIO_DIST="$(abspath $(DIST_DIR))" go test -count=1 -v -run '^TestRelease' ./cmd/sula-bio

SITE_MANIFEST_URL ?= https://bio.sula.page/releases/latest.json
GITHUB_MANIFEST_URL ?=
SITE_SIG_URL ?= https://bio.sula.page/releases/MANIFEST.sig
GITHUB_SIG_URL ?= $(if $(SYNC_TAG),https://github.com/tynvik/sula-bio/releases/download/$(SYNC_TAG)/latest.json.sig,https://github.com/tynvik/sula-bio/releases/latest/download/latest.json.sig)
SYNC_TAG ?=

verify-release-sync:
	./scripts/verify-release-sync.sh \
		--site-url "$(SITE_MANIFEST_URL)" \
		$(if $(GITHUB_MANIFEST_URL),--github-url "$(GITHUB_MANIFEST_URL)",) \
		$(if $(SITE_SIG_URL),--site-sig-url "$(SITE_SIG_URL)",) \
		$(if $(GITHUB_SIG_URL),--github-sig-url "$(GITHUB_SIG_URL)",) \
		$(if $(SYNC_TAG),--tag "$(SYNC_TAG)",)

clean:
	rm -rf bin $(DIST_DIR)
