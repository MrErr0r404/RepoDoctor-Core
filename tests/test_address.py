import pytest

from repodoctor_core.address import parse
from repodoctor_core.models import ScanError, Target


@pytest.mark.parametrize(("text", "wanted"), [
    ("https://github.com/owner/repo", Target("owner", "repo")),
    ("  github.com/owner/repo.git ", Target("owner", "repo")),
    ("owner/repo.js", Target("owner", "repo.js")),
    ("https://www.github.com/owner/repo/", Target("owner", "repo")),
    ("https://github.com/owner/repo/tree/feature/x", Target("owner", "repo", "feature/x")),
])
def test_good(text, wanted):
    assert parse(text) == wanted


@pytest.mark.parametrize("text", [
    "", "owner", "https://gitlab.com/owner/repo", "https://user:pw@github.com/owner/repo", "owner/..", "-x/repo", "settings/profile",
    "https://github.com/owner/repo?x=1", "https://github.com/owner/repo/tree/-x", "https://github.com/owner/repo/tree/a..b",
    "https://github.com/owner/repo/issues", "owner/repo/tree/main", "https://github.com:81/owner/repo", "owner/re po", "https://github.com/owner/repo/tree/",
])
def test_bad(text):
    with pytest.raises(ScanError):
        parse(text)
