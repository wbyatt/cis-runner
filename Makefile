# Convenience targets. `make help` lists them.
.DEFAULT_GOAL := help
SHELL := /bin/bash
PY ?= python3
OUT ?= reports
CONFIG ?= config/targets.yaml

.PHONY: help
help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

.PHONY: install
install: ## Install runtime dependencies (paramiko, ibm_db, PyYAML)
	$(PY) -m pip install -r requirements.txt

.PHONY: test
test: ## Run the unit test suite (no external deps required)
	$(PY) -m unittest discover -s tests -v

.PHONY: scan
scan: ## Run a live scan against $(CONFIG) -> $(OUT)
	$(PY) -m cis_runner -c $(CONFIG) --full-report -o $(OUT)

.PHONY: up
up: ## Build and start the dev DB2 fleet (heavy; ~minutes on first boot)
	docker compose up -d --build

.PHONY: wait
wait: ## Block until both DB2 endpoints report healthy
	@echo "waiting for db2cis-a / db2cis-b to become healthy..."
	@until [ "$$(docker inspect -f '{{.State.Health.Status}}' db2cis-a 2>/dev/null)" = healthy ] \
	    && [ "$$(docker inspect -f '{{.State.Health.Status}}' db2cis-b 2>/dev/null)" = healthy ]; do \
		sleep 10; echo "  ... still starting"; \
	done; echo "both healthy"

.PHONY: logs
logs: ## Tail the DB2 container logs
	docker compose logs -f

.PHONY: down
down: ## Stop the fleet (keeps data volumes)
	docker compose down

.PHONY: clean
clean: ## Stop the fleet and delete data volumes + reports
	docker compose down -v
	rm -rf $(OUT)/*.md $(OUT)/*.csv
