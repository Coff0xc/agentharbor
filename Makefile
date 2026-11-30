VERSION ?= 2.10.1
IMAGE   ?= agentharbor:$(VERSION)
GO      ?= go
PKG     ?= ./cmd/agentharbor

.PHONY: build test race vet fmt fmt-check tidy vuln ci image clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags='-s -w -buildid=' -o dist/agentharbor $(PKG)

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -w cmd internal eval

fmt-check:
	@files="$$(gofmt -l cmd internal eval)"; if [ -n "$$files" ]; then echo "$$files"; exit 1; fi

tidy:
	$(GO) mod tidy -diff

vuln:
	$(GO) run golang.org/x/vuln/cmd/govulncheck@latest ./...

ci: fmt-check tidy test race vet

image:
	docker build -t $(IMAGE) .

clean:
	rm -rf dist artifacts coverage.out
