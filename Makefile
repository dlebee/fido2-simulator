.PHONY: test e2e build
build:
	go build -o bin/fido2-simulator ./cmd/fido2-simulator
test:
	go vet ./...
	go test -race -count=1 ./...
e2e:
	./scripts/e2e.sh
