.PHONY: help install test lint serve validate scan clean

help: ## This list
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "%-10s %s\n", $$1, $$2}'

install: ## Install InfraCode and what the tests need
	pip install -e ".[dev]"

test: ## Run the tests
	python -m pytest

lint: ## Check the code
	ruff check .

serve: ## Open the web page on this machine
	python -m cli.main serve

validate: ## Validate every template
	@for f in templates/*/*.yaml; do python -m cli.main validate $$f || exit 1; done

scan: ## Scan every template; weak.yaml is wrong on purpose
	@for f in templates/*/*.yaml; do python -m cli.main scan $$f; echo; done

clean: ## Remove what the tests and Python leave behind
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info
