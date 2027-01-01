SHELL := bash -o pipefail
.DEFAULT_GOAL := help
.DELETE_ON_ERROR:
.SUFFIXES:
MAKEFLAGS += --warn-undefined-variables

# Space-separated paths, relative to the repo root, for fmt-select. Empty formats nothing.
FILES ?=

.PHONY: help
help: ## Show this help
	@awk 'BEGIN { FS = ":.*## " } \
		/^##@ / { printf "\n%s\n", substr($$0, 5) } \
		/^[a-zA-Z0-9_.\/-]+:([^=]|$$).*## / { printf "  %-24s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

##@ Test

.PHONY: check
check: ## Vet every package
	go vet ./...

.PHONY: test
test: ## Run the tests with the race detector
	go test -race ./...

##@ Lint

.PHONY: lint
lint: ## Run golangci-lint, which also checks formatting
	bin/golangci-lint run ./...

.PHONY: fmt
fmt: ## Format all Go code in place
	bin/golangci-lint fmt ./...

.PHONY: fmt-select
fmt-select: ## Format only the named files, e.g. make fmt-select FILES='multisign/multisign.go'
	$(if $(filter %.go,$(FILES)),bin/golangci-lint fmt $(filter %.go,$(FILES)))

##@ CI

.PHONY: ci
ci: check lint test ## Run exactly what CI runs
