# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Start ClarityNet from a checkout, no install needed:  python run.py [options]   (try --help)"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from claritynet.cli import main  # noqa: E402  (needs the path above)

if __name__ == "__main__":
    main()
