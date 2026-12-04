"""PyBuilder configuration for the Vulnerability Management Service (port 5007).

Developed by: Yehia Afesh

Run from this folder:  pyb            (clean, install dependencies, test with coverage, package)
                       pyb publish    (same, without reinstalling dependencies)
The sdist and wheel are written to target/dist/sidrms-vulnerabilities-service-2.0.0/dist/.
"""

import sys
from pathlib import Path

from pybuilder.core import Author, after, init, use_plugin

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.pyb_support import run_service_tests, stage_service_sources  # noqa: E402

use_plugin("python.core")
use_plugin("python.install_dependencies")
use_plugin("python.distutils")

SERVICE = "vulnerabilities"
MINIMUM_COVERAGE = 85

name = "sidrms-vulnerabilities-service"
version = "2.0.0"
summary = "SIDRMS Vulnerability Management Service"
description = "Flask REST service of the Security Incident Detection and Response Management System."
authors = [Author("Yehia Afesh", "")]
license = "MIT"
url = "https://github.com/Hassane-El-Khatib/Final_Project_435L_Sprint1"
default_task = ["clean", "install_dependencies", "publish"]


@init
def set_properties(project):
    """Declare sources, runtime and build dependencies, and packaging options."""
    project.set_property("dir_source_main_python", stage_service_sources(SERVICE))
    project.depends_on("flask", ">=3.0")
    project.depends_on("PyJWT", ">=2.8")
    project.depends_on("bcrypt", ">=4.0")
    project.depends_on("requests", ">=2.31")
    project.depends_on("python-dotenv", ">=1.0")
    project.depends_on("redis", ">=5.0")
    project.build_depends_on("pytest", ">=8.0")
    project.build_depends_on("pytest-cov", ">=5.0")
    project.set_property("distutils_classifiers", [
        "Programming Language :: Python :: 3",
        "Framework :: Flask",
        "License :: OSI Approved :: MIT License",
    ])


@after("run_unit_tests", only_once=True)
def run_pytest(project, logger, reactor):
    """Run the pytest suite with coverage; the build fails if a test fails or coverage is too low."""
    run_service_tests(logger, reactor, SERVICE, MINIMUM_COVERAGE)