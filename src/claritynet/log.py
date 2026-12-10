# ClarityNet by LucidaraSoft (https://lucidarasoft.com)
# Author: Oshan Pitigala
# SPDX-License-Identifier: Apache-2.0
"""Server mode's log: one plain line per event on standard output, which Docker and systemd keep.
Never log a password, cookie, token or secret link: name what changed, not its value."""

import time

server = False                                    # server mode: messages are log lines (cli.main sets it)
quiet = False                                     # --quiet: only warnings and errors


def set_mode(server_mode, only_problems):
    """Set by cli.main at start: server mode turns messages into log lines; --quiet keeps only WARN and ERROR."""
    global server, quiet
    server, quiet = server_mode, only_problems


def log(level, text):
    """One line: `YYYY-MM-DD HH:MM:SS  LEVEL  text`, local time. level is INFO, WARN or ERROR."""
    if quiet and level == "INFO":
        return
    one_line = " ".join(str(text).splitlines())   # a message can never start a line that looks like another entry
    print(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {level}  {one_line}", flush=True)


def say(text, level="INFO"):
    """A message for the person: a log line in server mode, an indented paragraph in the desktop terminal."""
    if server:
        log(level, text)
    else:
        print(f"\n  {text}", flush=True)
