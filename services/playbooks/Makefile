# Makefile for the Security Playbook and Response Automation Service (port 5009)
# Developed by: Abdul Rahman Habbal
#
# Run every target from this folder (services/playbooks). On Windows use Git Bash and
# "make PYTHON=python" if python3 is not on the PATH.

SERVICE := playbooks
PORT := 5009
ROOT := ../..
PYTHON ?= $(if $(filter Windows_NT,$(OS)),python,python3)
PYB ?= pyb
LABEL ?= before
IMAGE := sidrms-$(SERVICE):2.0.0

.PHONY: help install build test coverage package run profile compare docker-build docker-up docker-logs clean

help:          ## Show the available targets
	@echo "install       install runtime and development dependencies"
	@echo "build         PyBuilder build: clean, install deps, run tests with coverage, package"
	@echo "test          run the pytest suite of this service"
	@echo "coverage      run the tests and write the coverage report"
	@echo "package       create the sdist and wheel with PyBuilder (no dependency install)"
	@echo "run           start the service on port $(PORT)"
	@echo "profile       cProfile, line_profiler and memory_profiler on the workload (LABEL=before|after)"
	@echo "compare       compare the before and after profiling results"
	@echo "docker-build  build the Docker image $(IMAGE)"
	@echo "docker-up     start this service and its dependencies with Docker Compose"
	@echo "docker-logs   follow the container logs"
	@echo "clean         delete build, test and cache artefacts"

install:       ## Install runtime and development dependencies
	cd $(ROOT) && $(PYTHON) -m pip install -r requirements-dev.txt

build:         ## Full PyBuilder build
	$(PYB)

test:          ## Run the automated tests
	cd $(ROOT) && $(PYTHON) -m pytest services/$(SERVICE)/tests -v

coverage:      ## Tests with line and branch coverage
	cd $(ROOT) && $(PYTHON) -m pytest services/$(SERVICE)/tests -q --cov=services.$(SERVICE) --cov-report=term-missing --cov-report=html:services/$(SERVICE)/profiling/results/coverage_html

package:       ## Build the distributions only
	$(PYB) clean publish

run:           ## Start the service locally
	cd $(ROOT) && $(PYTHON) -m services.$(SERVICE).app

profile:       ## Profile the service with a repeatable workload
	cd $(ROOT) && $(PYTHON) -m services.$(SERVICE).profiling.workload --label $(LABEL)

compare:       ## Before/after comparison
	cd $(ROOT) && $(PYTHON) -m tools.profiling compare services/$(SERVICE)/profiling/results

docker-build:  ## Build the image from the repository root
	cd $(ROOT) && docker build -f services/$(SERVICE)/Dockerfile -t $(IMAGE) .

docker-up:     ## Start the container (and what it depends on)
	cd $(ROOT) && docker compose up -d --build $(SERVICE)

docker-logs:   ## Follow the container logs
	cd $(ROOT) && docker compose logs -f $(SERVICE)

clean:         ## Remove generated files
	$(PYTHON) $(ROOT)/tools/clean.py .
