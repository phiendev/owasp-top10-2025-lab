SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help up down reset logs status smoke

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*## "; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} /^[a-zA-Z_-]+:.*?## / { printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

up: ## Start the lab and wait until ready
	./scripts/up.sh

down: ## Stop the lab, keep runtime logs
	./scripts/down.sh

reset: ## Stop the lab and delete volumes and runtime logs
	./scripts/down.sh --volumes

logs: ## Follow container logs
	docker compose logs -f --tail=100

status: ## Show container status
	docker compose ps

smoke: ## Check every lab endpoint answers from the attacker container
	./scripts/smoke.sh
