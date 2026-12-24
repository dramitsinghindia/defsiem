# DefSIEM developer entry points. `make help` lists targets.
SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
K8S_SCHEMA_VERSION ?= 1.31.0
PYTHON ?= python3
SCRIPTS := defsiem_build.sh $(wildcard lib/*.sh) $(wildcard tests/*.sh) $(wildcard packaging/*.sh)

.PHONY: help dev lint validate test pytest check build e2e clean

help: ## Show this help
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

dev: ## Editable install with test extras
	$(PYTHON) -m pip install -e ".[test]" pyflakes

lint: ## shellcheck + yamllint + pyflakes + console JS syntax
	shellcheck -x -S style $(SCRIPTS)
	yamllint -s .
	$(PYTHON) -m pyflakes src tests
	node --check src/defsiem/server/console/app.js

validate: ## kubeconform every kustomization (needs kubectl + kubeconform)
	@for k in $$(find deploy/k8s -name kustomization.yaml -printf '%h\n' | sort); do \
		echo "== $$k"; kubectl kustomize "$$k" | kubeconform -strict -summary -kubernetes-version $(K8S_SCHEMA_VERSION) -; \
	done

pytest: ## Python unit, API and in-process mTLS end-to-end tests
	$(PYTHON) -m pytest -o addopts="" -q

test: pytest ## All hermetic tests (pytest + build-suite/conformance)
	tests/run_tests.sh

check: lint validate test ## All local quality gates

build: ## Full pipeline (requires root + podman)
	sudo ./defsiem_build.sh --target all

e2e: ## kind/Podman geo-HA E2E (requires root, ~8-10 GB RAM)
	sudo ./defsiem_build.sh --target smoke

clean: ## Remove build/output
	sudo ./defsiem_build.sh --clean
