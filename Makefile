# DefSIEM developer entry points. `make help` lists targets.
SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
K8S_SCHEMA_VERSION ?= 1.31.0
SCRIPTS := defsiem_build.sh $(wildcard lib/*.sh) $(wildcard tests/*.sh)

.PHONY: help lint validate test check build e2e clean

help: ## Show this help
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

lint: ## shellcheck + yamllint
	shellcheck -x -S style $(SCRIPTS)
	yamllint -s .

validate: ## kubeconform every kustomization (needs kubectl + kubeconform)
	@for k in $$(find deploy/k8s -name kustomization.yaml -printf '%h\n' | sort); do \
		echo "== $$k"; kubectl kustomize "$$k" | kubeconform -strict -summary -kubernetes-version $(K8S_SCHEMA_VERSION) -; \
	done

test: ## Hermetic unit, PKI, supply-chain and architecture tests
	tests/run_tests.sh

check: lint validate test ## All local quality gates

build: ## Full pipeline (requires root + podman)
	sudo ./defsiem_build.sh --target all

e2e: ## kind/Podman geo-HA E2E (requires root, ~8-10 GB RAM)
	sudo SMOKE_TESTS=1 ./defsiem_build.sh --target smoke

clean: ## Remove build/output/ccache
	sudo ./defsiem_build.sh --clean
