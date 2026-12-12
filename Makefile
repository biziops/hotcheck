.PHONY: verify linux
verify:
	./formal/check.sh
	go mod verify
	go vet ./...
	go test -race ./...
linux: verify
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -o hotcheck ./cmd/hotcheck
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -o live ./cmd/live
