# Build the reasoner binary for a checkout (the image builds it in its own stage).
GO_IMAGE ?= golang:1.25-alpine
bin/reasoner: main.go $(wildcard *.mg) go.mod go.sum
	mkdir -p bin
	docker run --rm -v "$(CURDIR)":/src -w /src -e GOCACHE=/tmp/gocache -e GOMODCACHE=/tmp/gomod \
	  $(GO_IMAGE) sh -c 'CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/reasoner . && go test ./...'
.PHONY: test
test:
	docker run --rm -v "$(CURDIR)":/src -w /src -e GOCACHE=/tmp/gocache -e GOMODCACHE=/tmp/gomod \
	  $(GO_IMAGE) sh -c 'gofmt -l . && go vet ./... && go test ./...'
