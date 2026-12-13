"""Make the package importable when pytest runs from a checkout.

Contributors clone the repo and type `pytest` without installing it first; that has to
work, because the zero-install story is part of the project.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))
