.PHONY: lint format test test-ci

lint: ## Run ruff, black, and mypy
	poetry run ruff check src/
	poetry run black --check src/
	# poetry run mypy --check src/mappings_explorer/

format: ## Fix lint and formatting issues in src/
	poetry run python make/wrap_long_strings.py src/
	poetry run ruff check --fix-only src/
	poetry run black --preview src/
	poetry run black src/
	poetry run ruff check src/

test: ## Run Python tests
	poetry run pytest --cov=src/ --cov-report=term-missing

test-ci: ## Run Python tests with XML coverage report
	poetry run pytest --cov=src/ --cov-report=xml
