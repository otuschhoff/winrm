NO_COLOR=\033[0m
OK_COLOR=\033[32;01m
ERROR_COLOR=\033[31;01m
WARN_COLOR=\033[33;01m

all: deps
	@mkdir -p bin/
	@printf "$(OK_COLOR)==> Building$(NO_COLOR)\n"
	@go build ./...
	@go build -o bin/winrm ./cmd/winrm

deps:
	@printf "$(OK_COLOR)==> Downloading dependencies$(NO_COLOR)\n"
	@go mod download

updatedeps:
	@go get -u ./... && go mod tidy

clean:
	@rm -rf bin/ pkg/ src/ profile.cov

format:
	@go fmt ./...

ci: deps
	@printf "$(OK_COLOR)==> Testing with race detector and coverage...$(NO_COLOR)\n"
	"$(CURDIR)/scripts/test.sh"

test: deps
	@printf "$(OK_COLOR)==> Testing...$(NO_COLOR)\n"
	@go test -race -shuffle=on -count=1 ./...

lint:
	@printf "$(OK_COLOR)==> Linting...$(NO_COLOR)\n"
	@golangci-lint-report run --config .golangci.yml

vuln:
	@printf "$(OK_COLOR)==> Scanning for vulnerabilities...$(NO_COLOR)\n"
	@govulncheck ./...

.PHONY: all clean deps format test ci lint vuln updatedeps
