"""Build hook for pyproject.toml. It leaves command line scripts and fixture-bound tools out of the wheel."""
from setuptools import setup
from setuptools.command.build_py import build_py

# Modules that read the source tree's schema, fixtures or vector folders, or that run only as scripts.
SCRIPTS = {
    ("trust_requirements_profile.tools", "trp_oscal"),
    ("trust_requirements_profile.tools.demo", "gen_sovereignty"),
    ("trust_requirements_profile.tools.demo", "gen_multi_party"),
    ("trust_requirements_profile.vtr", "make_vectors"),
    ("trust_requirements_profile.vtr", "make_robustness_vectors"),
    ("trust_requirements_profile.vtr", "vtr_emit"),
    ("trust_requirements_profile.vtr", "vtr_verify"),
}


class BuildPy(build_py):
    def check_package(self, package, package_dir):
        return None  # the tools and vtr folders install without an __init__.py on purpose

    def find_package_modules(self, package, package_dir):
        return [m for m in super().find_package_modules(package, package_dir) if (m[0], m[1]) not in SCRIPTS]


setup(cmdclass={"build_py": BuildPy})
