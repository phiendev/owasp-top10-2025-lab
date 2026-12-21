SHELL := /bin/bash
.DEFAULT_GOAL := help

.PHONY: help up down reset logs status smoke exploit benign attacks attack-waf benign-waf detect test-detections scan scan-sast scan-sca scan-secrets scan-dast test-scans verify test-report evidence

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

exploit: ## Run the ten OWASP Top 10:2025 exploit checks from the attacker container
	./scripts/attacks.sh exploit

benign: ## Run normal user traffic (false-positive baseline)
	./scripts/attacks.sh benign

attacks: exploit benign ## Run the exploit checks and benign traffic

benign-waf: ## Send benign traffic through the ModSecurity WAF
	LAB_URL=http://waf:8080 ./scripts/attacks.sh benign

attack-waf: ## Send attack traffic through the WAF (for detection demo)
	LAB_URL=http://waf:8080 ./scripts/attacks.sh exploit --expect any

detect: ## Run detection rules over WAF and app audit logs
	python3 detections/detect.py

test-detections: ## Run the assert-based detection rule self-checks
	python3 detections/test_detect.py

scan: scan-sast scan-sca scan-secrets ## Run static security scans (Semgrep, Trivy, Gitleaks)

scan-sast: ## Run Semgrep SAST with the local rules over the Flask app
	./scripts/scans.sh sast

scan-sca: ## Run Trivy dependency scan (vulnerable vs secure requirements)
	./scripts/scans.sh sca

scan-secrets: ## Run Gitleaks over git history
	./scripts/scans.sh secrets

scan-dast: ## Run ZAP baseline against the running app (headers before/after)
	./scripts/scans.sh dast

test-scans: ## Run the assert-based scan report validation self-checks
	python3 scripts/test_scan.py

verify: ## Run the full vulnerable/secure verification and write the matrix report
	python3 scripts/verify.py

test-report: ## Run the assert-based verification report self-checks
	python3 scripts/test_report.py

evidence: ## Regenerate docs/evidence from the latest make verify run
	python3 scripts/evidence.py
