"""Helpers shared by the PyBuilder build.py of every service."""

import shutil
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SKIPPED = ("tests", "profiling", "__pycache__", "build_src", "target", ".pybuilder", "build.py", "Makefile",
           "Dockerfile", "*.pyc", "results")


def stage_service_sources(service):
    """Copy one service and the shared packages it imports into services/<service>/build_src.

    PyBuilder packages everything under its source directory, so the staging folder holds
    exactly what the service needs at run time: common/, database/ and services/<service>/.
    Returns the folder name relative to the service directory.
    """
    service_dir = REPO_ROOT / "services" / service
    stage = service_dir / "build_src"
    shutil.rmtree(stage, ignore_errors=True)
    ignore = shutil.ignore_patterns(*SKIPPED)
    shutil.copytree(REPO_ROOT / "common", stage / "common", ignore=ignore)
    shutil.copytree(REPO_ROOT / "database", stage / "database",
                    ignore=shutil.ignore_patterns("*.db", "*.db-*", "*.offline", "__pycache__"))
    (stage / "services").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "services" / "__init__.py", stage / "services" / "__init__.py")
    shutil.copytree(service_dir, stage / "services" / service, ignore=ignore)
    return "build_src"


def run_service_tests(logger, reactor, service, minimum_coverage):
    """Run the service's pytest suite with coverage in PyBuilder's build virtual environment."""
    python = reactor.python_env_registry["build"].executable[0]
    command = [python, "-m", "pytest", f"services/{service}/tests", f"--cov=services.{service}",
               "--cov-report=term-missing", f"--cov-fail-under={minimum_coverage}", "-q"]
    logger.info("Running %s", " ".join(command[1:]))
    result = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True)
    for line in (result.stdout + result.stderr).splitlines():
        if line.strip():
            logger.info(line)
    if result.returncode != 0:
        raise RuntimeError(f"pytest failed for the {service} service (exit code {result.returncode})")
