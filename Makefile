.PHONY: setup up down logs test-core test-backend typecheck frontend-api-smoke e2e demo verify
setup:        ## create .env with random secrets
	python3 scripts/generate_secrets.py
up:           ## start the development stack
	docker compose up --build -d
down:
	docker compose down
logs:
	docker compose logs -f --tail=100
test-core:    ## framework-free unit tests (stdlib + requests + cryptography only)
	cd backend && python3 -m unittest discover -s tests/core -t . -v
test-backend: ## full backend suite (needs: pip install -r backend/requirements-dev.txt)
	cd backend && python3 -m pytest
typecheck:    ## real dependencies required: cd frontend && npm install
	cd frontend && npm run typecheck
frontend-api-smoke: ## deterministic API error/timeout contract checks (no server required)
	cd frontend && npm run test:api
e2e:          ## stack must be running; cd frontend && npx playwright install chromium
	cd frontend && npx playwright test
demo:         ## two-organization scenario against the running stack
	python3 scripts/demo_seed.py
verify:       ## run every check that is possible on this machine and report honestly
	sh scripts/verify_all.sh
