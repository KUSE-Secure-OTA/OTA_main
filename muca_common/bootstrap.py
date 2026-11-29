"""Import helper: ``import muca_common.bootstrap`` is not enough by itself because the
package must already be importable. Components therefore use the snippet::

    import sys, pathlib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[N]))

and then call :func:`init` to load ``config/muca.env`` if the shell wrapper did not.
"""
from __future__ import annotations

import os

from .settings import REPO_ROOT, load_env_file


def init() -> None:
    env_file = os.environ.get("MUCA_ENV_FILE") or str(REPO_ROOT / "config" / "muca.env")
    load_env_file(env_file, override=False)
