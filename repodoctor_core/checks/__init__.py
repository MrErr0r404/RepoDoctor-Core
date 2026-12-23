"""The checks, in the order in which the report shows them.

To add one: write a class with `key`, `label`, `tool`, `area`, `nothing`, `eligible()` and `run()`, add it to ALL,
and give it a time limit in config.CHECK_SECONDS.
"""

from .docs import LinksCheck, ReadmeCheck
from .eslint import EslintCheck
from .packages import PackagesCheck
from .ruff import RuffCheck
from .secrets import SecretsCheck

ALL = (SecretsCheck, PackagesCheck, RuffCheck, EslintCheck, ReadmeCheck, LinksCheck)
