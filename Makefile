# NetScanner — local laptop + iPhone companion targets
SHELL := /bin/bash
.DEFAULT_GOAL := help

COMPOSE := docker compose
AGENT_HOST_PORT := 18080
DOCS_HOST_PORT := 8088
ENV_FILE := .env
EXPO_DIR := mobile/expo
IOS_DIR := mobile/ios

.PHONY: help local device ios expo device-android menubar stop test logs status env doctor open-local open-device discover prepare watch-discover host-pi deploy-pi

help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; printf "NetScanner Make targets\n\n"} /^[a-zA-Z_-]+:.*?##/ { printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

env: ## Ensure .env exists (from .env.example)
	@if [[ ! -f $(ENV_FILE) ]]; then \
		cp .env.example $(ENV_FILE); \
		echo "Created $(ENV_FILE) — set NETSCANNER_API_TOKEN before sharing on LAN."; \
	else \
		echo "$(ENV_FILE) already present"; \
	fi

prepare: ## Auto-detect Wi‑Fi IP/subnet (no prompts)
	@./scripts/prepare-local-env.sh

local: env prepare ## Run on laptop + auto-discover real LAN (Fing-style)
	@$(COMPOSE) up --build -d scanner-agent docs-site
	@echo "==> Waiting for agent…"
	@for i in $$(seq 1 40); do \
		curl -sf http://127.0.0.1:$(AGENT_HOST_PORT)/health >/dev/null && break; \
		sleep 1; \
		if [[ $$i -eq 40 ]]; then echo "agent failed to start"; exit 1; fi; \
	done
	@./scripts/host-discover.sh
	@./scripts/sync-discovery-interval.sh || true
	@echo ""
	@echo "Laptop dashboard:  http://localhost:$(AGENT_HOST_PORT)"
	@echo "User guide:        http://localhost:$(DOCS_HOST_PORT)"
	@echo "API token:         $$(grep ^NETSCANNER_API_TOKEN= $(ENV_FILE) | cut -d= -f2-)"
	@echo "Scan interval:     $$(grep ^NETSCANNER_DISCOVERY_INTERVAL_SEC= $(ENV_FILE) | cut -d= -f2-)s (Dashboard → Settings)"
	@echo "Scan mode:         live (auto-detected subnet)"
	@echo ""
	@echo "Tip: open with  make open-local"
	@echo "Always-on loop:    make watch-discover"

discover: ## Re-run host ARP/ping discovery into the running agent
	@./scripts/prepare-local-env.sh
	@./scripts/host-discover.sh

watch-discover: ## Loop host discovery using Settings/env interval (default 30m)
	@./scripts/host-discover-loop.sh

host-pi: env prepare ## Linux/Pi: agent with host networking (see docker-compose.host.yml)
	@$(COMPOSE) -f docker-compose.yml -f docker-compose.host.yml up --build -d scanner-agent
	@echo "Pi/host agent on http://$$(hostname -I 2>/dev/null | awk '{print $$1}'):8080 (or localhost:8080)"
	@echo "Keep LAN fresh with: make watch-discover"

deploy-pi: env ## Build arm64 image on Mac and deploy to Pi (PI_HOST/PI_USER/PI_PASSWORD)
	@./scripts/deploy-pi.sh

device: env prepare ## Build + install native iOS companion on a connected iPhone
	@./scripts/device-deploy.sh

ios: env prepare ## Open native SwiftUI project in Xcode (manual Run)
	@./scripts/ios-deploy.sh

expo: env prepare ## Expo Go companion (QR) — fallback to make device
	@./scripts/expo-deploy.sh

device-android: env prepare ## Expo Android companion (emulator or device)
	@./scripts/expo-android.sh

menubar: ## Open Mac menu bar companion sources
	@open mobile/macos-menubar || true
	@echo "Create a macOS App target in Xcode, add NetScannerMenuBarApp.swift (MenuBarExtra)."
	@echo "Docs: docs/macos-menubar.md"

open-local: ## Open laptop dashboard in the default browser
	@open "http://localhost:$(AGENT_HOST_PORT)" || true

open-device: ## Print iPhone LAN URL (and open if possible)
	@./scripts/print-device-url.sh --open

stop: ## Stop local Compose services
	@$(COMPOSE) stop scanner-agent docs-site

down: ## Stop and remove local Compose services
	@$(COMPOSE) down

test: env ## Run containerized test suite
	@$(COMPOSE) --profile test build test
	@$(COMPOSE) --profile test run --rm --no-deps test

logs: ## Tail scanner-agent logs
	@$(COMPOSE) logs -f scanner-agent

status: ## Show Compose status + LAN URL for iPhone
	@$(COMPOSE) ps
	@echo ""
	@./scripts/print-device-url.sh || true

doctor: ## Check Docker / Node / LAN prerequisites
	@./scripts/doctor.sh
