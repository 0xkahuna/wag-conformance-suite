GOFUMPT := go run mvdan.cc/gofumpt@v0.8.0 -extra
GOLANGCI := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0
PRETTIER := pnpm dlx prettier@3.6.2
FILES := 'interop/**/*.mjs' '.github/workflows/*.yml' '*.md' .prettierrc.json .golangci.yml action.yml report-v1.schema.json

FUZZTIME ?= 10s

.PHONY: check fmt fmt-check lint fuzz dist
check: fmt-check lint
	node --check interop/peer.mjs

dist:
	mkdir -p dist
	set -e; for os in linux darwin windows; do \
		for arch in amd64 arm64; do \
			name=wag-$$os-$$arch; \
			if [ "$$os" = windows ]; then name=$$name.exe; fi; \
			CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -buildvcs=false -o dist/$$name ./cmd/wag; \
		done; \
	done
	cd dist && shasum -a 256 wag-* > SHA256SUMS

lint:
	go vet ./...
	$(GOLANGCI) run ./...

fuzz:
	go test . -run '^$$' -fuzz '^FuzzGrantWindow$$' -fuzztime=$(FUZZTIME) -parallel=2
	go test ./suite -run '^$$' -fuzz '^FuzzIssuerHistory$$' -fuzztime=$(FUZZTIME) -parallel=2
	go test ./suite -run '^$$' -fuzz '^FuzzRedemptionTrace$$' -fuzztime=$(FUZZTIME) -parallel=2

fmt:
	$(GOFUMPT) -w .
	$(PRETTIER) --write $(FILES)

fmt-check:
	@files="$$($(GOFUMPT) -l .)" || exit 1; \
	if [ -n "$$files" ]; then printf 'Run make fmt to format:\n%s\n' "$$files"; exit 1; fi
	$(PRETTIER) --check $(FILES)
