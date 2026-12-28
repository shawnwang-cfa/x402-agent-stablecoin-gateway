.PHONY: vet test bench run

vet:
	go vet ./...

test:
	go test -race -cover -v ./...

bench:
	go test -run=^$$ -bench=. -benchmem -benchtime=1s ./...

run:
	go run ./cmd/gateway
