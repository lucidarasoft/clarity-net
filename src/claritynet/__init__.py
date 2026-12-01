# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""ClarityNet: see every device on your local network (Wi-Fi or cable) in a live dashboard.

    python run.py                         scan, then open the dashboard in your browser
    python run.py --save devices.html     scan once and write a standalone HTML report
    python run.py --subnet 192.168.1.0/24 scan a specific range
    python run.py --demo                  preview the dashboard with made-up devices
    python run.py --every 5               also scan in the background every 5 minutes
    python run.py --port 9000             use another dashboard port (default 8765)
    python run.py --startup on            start quietly at sign-in (Windows, macOS, Linux)

When installed (pip install .), the same works as: claritynet [options]
Needs Python 3.8+ and nothing else. Works on Windows, macOS and Linux.
Only scan networks you own or have permission to scan.
"""

__version__ = "1.0.dev0"         # MAJOR.MINOR; a release sets the patch from the git tags (tools/version.py)
__build__ = ""                   # the release's build ID, for example "261116-0231-run57.1"; empty from source
__author__ = "Oshan Pitigala"


def version_text():
    """'1.2.3 (build 261116-0231-run57.1)' for a release, '1.0.dev0' from source."""
    return f"{__version__} (build {__build__})" if __build__ else __version__
