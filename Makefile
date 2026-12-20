# RustGate developer targets. Prerequisites: Rust stable (rust-toolchain.toml), Node 22 LTS,
# PostgreSQL 16 server binaries (initdb/pg_ctl) or an existing server, python3, openssl.
# Linux and macOS are supported for local runs; Docker is needed only for compose-* targets.
SHELL := /bin/bash
PG_URL ?= postgres://rustgate@127.0.0.1:55432
PG_START ?= scripts/pg-local.sh start >/dev/null
TEST_ENV := RUSTGATE_REQUIRE_DB=1 RUSTGATE_TEST_DATABASE_URL=$(PG_URL)/postgres
COMPOSE := docker compose -f deploy/compose.yaml

.PHONY: help prereqs build frontend dev demo test test-rust test-frontend lint e2e site-check qg qg-full restore-drill \
        openapi check-openapi down test-swarm install compose-up compose-demo compose-down ci

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-15s %s\n", $$1, $$2}'

prereqs: ## Check local tools
	@for t in cargo node npm python3 openssl psql; do command -v $$t >/dev/null || { echo "missing: $$t"; exit 1; }; done
	@ls -d /usr/lib/postgresql/*/bin >/dev/null 2>&1 || command -v pg_ctl >/dev/null || { echo "missing: PostgreSQL server (pg_ctl)"; exit 1; }
	@echo "prerequisites present"

frontend/node_modules: frontend/package-lock.json
	cd frontend && npm ci --no-audit --no-fund
	@touch $@

build: frontend/node_modules ## Build all binaries and the console
	cargo build --workspace --locked
	cd frontend && npm run build

dev: build ## Run the pilot-profile stack locally (no Docker) on 127.0.0.1:8088
	RUSTGATE_STACK_DIR=.data/dev RUSTGATE_STACK_DB=rustgate_dev scripts/local-stack.sh --profile pilot

demo: build ## Run the labelled demo stack locally with a fixture agent and seed data
	RUSTGATE_STACK_DIR=.data/demo RUSTGATE_STACK_DB=rustgate_demo scripts/local-stack.sh --fresh --profile demo --seed

test: test-rust test-frontend ## All unit, API and integration tests (starts local PostgreSQL)

test-rust:
	$(PG_START)
	cargo build --workspace --locked
	$(TEST_ENV) cargo test --workspace --locked

test-frontend: frontend/node_modules
	cd frontend && npm test

lint: frontend/node_modules ## Formatting, clippy, typecheck and eslint
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets --locked -- -D warnings
	cd frontend && npm run typecheck && npm run lint

e2e: build ## Browser tests against a fresh local stack (Playwright + bundled Chromium)
	$(PG_START)
	cd frontend && npx playwright test

site-check: frontend/node_modules ## Browser check of the static landing page in site/ (no network)
	node scripts/site-check.mjs

qg: ## Scaled quality-gate measurements (also part of `make test`)
	$(PG_START)
	$(TEST_ENV) cargo test -p rustgate-controller --test quality_gates -- --nocapture

qg-full: ## Full PRD section 7 sizes (about 12 minutes)
	$(PG_START)
	RUSTGATE_QG_FULL=1 $(TEST_ENV) cargo test --release -p rustgate-controller --test quality_gates -- --nocapture --test-threads=1

restore-drill: ## Backup, isolated restore, verification and rollback on local resources
	cargo build --workspace --locked
	python3 scripts/restore-drill.py

openapi: ## Regenerate docs/openapi.json and the frontend types
	cargo run -q -p rustgate-controller -- openapi docs/openapi.json
	cd frontend && npm run gen:api

check-openapi: openapi ## Fail if the committed OpenAPI document or types are stale
	git diff --exit-code docs/openapi.json frontend/src/api/schema.d.ts

down: ## Stop the local PostgreSQL started by these targets
	scripts/pg-local.sh stop

test-swarm: ## Opt-in live test against a DISPOSABLE lab Swarm (see scripts/test-swarm.sh)
	scripts/test-swarm.sh

install: ## One command: secrets, build, start the Compose stack, first administrator (./install.sh)
	./install.sh

compose-up: ## Build and start the pilot stack with Docker Compose (explicit Docker use)
	scripts/gen-secrets.sh
	$(COMPOSE) up -d --build

compose-demo: ## Compose stack with labelled demo fixtures and a fixture agent
	scripts/gen-secrets.sh
	RUSTGATE_PROFILE=demo $(COMPOSE) --profile demo up -d --build

compose-down: ## Stop the Compose stack (keeps volumes)
	$(COMPOSE) --profile demo down

ci: lint test e2e site-check check-openapi ## What CI runs
