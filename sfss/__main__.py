"""Allow ``python -m sfss``."""

import sys

from .cli import main

sys.exit(main())
