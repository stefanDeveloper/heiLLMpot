COMPOSE ?= docker compose
NODE_ID ?= node-local-1
DEPLOYMENT_ID ?= local-default
CONTEXT ?= university
ORCHESTRATOR_URL ?= http://localhost:8080
ANALYSIS_OUT ?= analysis/output
HONEYPOT_LOG ?= honeybot/honeypot.log
SSH_BUNDLE_PATH ?= build/ssh_bundle
SSH_GOLDEN_QCOW2 ?= build/golden.qcow2
SSH_VM_RUNTIME ?= build/vm_instances
SSH_VM_ARCH ?= auto

ifneq (,$(wildcard .env))
include .env
export
endif

.PHONY: env certs up down logs ps register-node up-node up-web \
        generate-web generate-ssh generate-ssh-fixture build-ssh-golden \
        verify-ssh smoke-ssh-vm test push-honeybot dashboard analyze \
        db-analysis db-shell clean-analysis assets

env:
	@test -f .env || cp .env.example .env
	@echo "Using .env (edit secrets before public deployment)."

certs:
	@ORCHESTRATOR_CN=$${ORCHESTRATOR_CN:-localhost} bash scripts/gen_pki.sh $(NODE_ID)

# ─── Independent Generation Pipelines ────────────────────────────────────────

generate-web:
	python3 -m generator.cli --target web --context $(CONTEXT) $(GEN_ARGS)

generate-ssh:
	python3 -m generator.ssh.cli --context $(CONTEXT) --deployment-id $(DEPLOYMENT_ID) --arch $(SSH_VM_ARCH) --out $(SSH_BUNDLE_PATH) $(GEN_ARGS)

generate-ssh-fixture:
	python3 -m generator.ssh.cli --offline-fixture --context $(CONTEXT) --deployment-id $(DEPLOYMENT_ID) --arch $(SSH_VM_ARCH) --out $(SSH_BUNDLE_PATH) $(GEN_ARGS)

build-ssh-golden:
	@test -f "$(SSH_BUNDLE_PATH)/cloud-init/user-data" || $(MAKE) generate-ssh-fixture DEPLOYMENT_ID=$(DEPLOYMENT_ID) SSH_BUNDLE_PATH=$(SSH_BUNDLE_PATH)
	python3 -c 'from honeybot.ssh.vm import GoldenImageBuilder; GoldenImageBuilder().build_golden_image("$(SSH_BUNDLE_PATH)", "$(SSH_GOLDEN_QCOW2)")'

# ─── Independent Runtime Deployment Profiles ─────────────────────────────────

up: env certs
	$(COMPOSE) --profile orchestrator up -d --build postgres orchestrator nginx dashboard

up-node: env certs
	$(COMPOSE) --profile node up -d --build honeybot

up-web: env certs
	$(COMPOSE) --profile orchestrator --profile web up -d --build

push-honeybot:
	@echo "Building and pushing Web honeybot for linux/amd64..."
	docker buildx build --platform linux/amd64 -t $${HONEYBOT_IMAGE:-heillmpot/honeybot:latest} --push ./honeybot/web

dashboard: env
	$(COMPOSE) --profile orchestrator up -d --build dashboard

down:
	$(COMPOSE) --profile orchestrator --profile web down

logs:
	$(COMPOSE) --profile orchestrator --profile web logs -f --tail=200

ps:
	$(COMPOSE) --profile orchestrator --profile web ps

register-node:
	python3 scripts/register_node.py \
		--url $(ORCHESTRATOR_URL) \
		--node-id $(NODE_ID) \
		--api-key "$${NODE_API_KEY:-dev-api-key}" \
		--env-file .env

# ─── Verification & Analysis ─────────────────────────────────────────────────

verify-ssh:
	python3 scripts/verify_ssh_honeypot.py --bundle $(SSH_BUNDLE_PATH) $(VERIFY_ARGS)

smoke-ssh-vm:
	python3 scripts/smoke_test_ssh_vm.py --bundle $(SSH_BUNDLE_PATH) $(SMOKE_ARGS)

test:
	python3 -m unittest discover -s tests -v

analyze:
	python3 scripts/analyze_honeypot.py --log-file $(HONEYPOT_LOG) --out $(ANALYSIS_OUT)

db-analysis:
	$(COMPOSE) exec -T postgres psql -U $${DB_USER:-orchestrator_app} -d $${DB_NAME:-honeypot_db} < analysis/summary.sql

db-shell:
	$(COMPOSE) exec postgres psql -U $${DB_USER:-orchestrator_app} -d $${DB_NAME:-honeypot_db}

clean-analysis:
	rm -rf $(ANALYSIS_OUT)

assets:
	python3 scripts/render_demo_gif.py --output docs/assets/demo.gif
