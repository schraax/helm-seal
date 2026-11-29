BINARY := bin/helm-seal
VERSION := $(shell sed -n 's/^version:[[:space:]]*"\?\([^"]*\)"\?$$/\1/p' plugin.yaml | head -n 1)
LDFLAGS := -s -w -X github.com/schraax/helm-seal/internal/cli.Version=$(VERSION)

.PHONY: build test lint clean install-plugin

build:
	@mkdir -p bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/helm-seal

test:
	go test -v -race ./...

vet:
	go vet ./...

install-plugin: build
	helm plugin install .

clean:
	rm -rf bin
