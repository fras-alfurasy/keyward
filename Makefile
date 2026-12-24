# Keyward Makefile — Local Dev, Seeding, Testing & Production Builds

.DEFAULT_GOAL := help

KEYWARD_LISTEN_ADDR ?= 127.0.0.1:8080
KEYWARD_DATABASE_URL ?= sqlite://keyward.db?mode=rwc
KEYWARD_ISSUER_URL ?= http://localhost:8080
KEYWARD_ADMIN_API_KEY ?= dev-admin-secret
SEED_FILE ?= config/seed-identity.yaml
RUST_LOG ?= keyward=info,tower_http=info

export KEYWARD_LISTEN_ADDR
export KEYWARD_DATABASE_URL
export KEYWARD_ISSUER_URL
export KEYWARD_ADMIN_API_KEY
export RUST_LOG

.PHONY: help build build-release build-postgres run run-release seed seed-config diff smoke test test-all docker-up docker-down demo-shop docker-demo docker-demo-down clean-db

help: ## Show available Make targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

build: ## Compile debug binary (SQLite default)
	cargo build

build-release: ## Compile optimized release single-binary (SQLite default)
	cargo build --release

build-postgres: ## Compile optimized release binary for PostgreSQL
	cargo build --release --no-default-features --features postgres

run: ## Run Keyward server in SQLite edge mode (debug build)
	cargo run -- serve

run-release: build-release ## Build & run optimized Keyward release binary
	./target/release/keyward serve

seed-config: ## Apply declarative GitOps seed manifest (orgs/projects/roles/clients)
	@if [ -x ./target/release/keyward ]; then \
		./target/release/keyward config apply --file $(SEED_FILE); \
	else \
		cargo run -- config apply --file $(SEED_FILE); \
	fi

diff: ## Dry-run GitOps diff against seed manifest (zero DB mutations)
	@if [ -x ./target/release/keyward ]; then \
		./target/release/keyward config diff --file $(SEED_FILE); \
	else \
		cargo run -- config diff --file $(SEED_FILE); \
	fi

seed: ## Seed orgs, projects, roles, OAuth clients, and demo users (server must be running)
	SEED_FILE=$(SEED_FILE) ./scripts/seed.sh

smoke: ## Run live end-to-end smoke tests against running Keyward server
	./scripts/smoke-test.sh

test: ## Run Rust unit and integration tests with warnings as errors
	RUSTFLAGS="-D warnings" cargo test

test-all: ## Run full test suite + verify Postgres and dual-DB feature builds
	RUSTFLAGS="-D warnings" cargo test
	RUSTFLAGS="-D warnings" cargo check --no-default-features --features postgres
	RUSTFLAGS="-D warnings" cargo check --all-features --tests

docker-up: ## Launch PostgreSQL + Keyward via Docker Compose
	docker compose up --build

docker-down: ## Stop Docker Compose stack
	docker compose down

demo-shop: ## Run the NovaShop e-commerce demo locally on http://localhost:3000 (Keyward on :8080)
	node examples/ecommerce-shop/server.js

docker-demo: ## Launch full PostgreSQL + Keyward + NovaShop e-commerce demo via Docker Compose
	docker compose -f docker-compose.yml -f examples/ecommerce-shop/docker-compose.demo.yml up --build

docker-demo-down: ## Stop the Docker Compose e-commerce demo stack
	docker compose -f docker-compose.yml -f examples/ecommerce-shop/docker-compose.demo.yml down

clean-db: ## Remove local SQLite database files to start fresh
	rm -f keyward.db keyward.db-shm keyward.db-wal
