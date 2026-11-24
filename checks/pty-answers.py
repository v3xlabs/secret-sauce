"""Runs a command on a pseudo-terminal and answers each of its prompts with the next line of the first argument, for the checks of the flake.

A prompt is the last line so far when it starts with `? ` and ends in `]`, a question such as `? Create x at host? [Y/n]`, or in `:`, a hidden prompt such as `? x (required by y):`.
Each answer goes out once its prompt shows, and the answer to a hidden prompt once the terminal stops its echo, so the output never shows it.
When the echo stays on for 5 seconds, the helper stops the command and fails without sending that answer.
The output is what the terminal shows, with no carriage returns.
"""

import os
import pty
import re
import signal
import sys
import termios
import time


def echo_off(fd):
    """Whether the terminal turns its echo off within 5 seconds, because a prompt shows before the program turns it off."""
    for _ in range(500):
        if not termios.tcgetattr(fd)[3] & termios.ECHO:
            return True
        time.sleep(0.01)
    return False


answers = sys.argv[1].split("\n")
pid, fd = pty.fork()
if pid == 0:
    os.execvp(sys.argv[2], sys.argv[2:])
shown = b""
pending = b""
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    shown += chunk
    pending += chunk
    # Colors do not change what a prompt is.
    tail = re.sub(rb"\x1b\[[0-9;]*m", b"", pending).rstrip(b" ")
    line = tail.rsplit(b"\n", 1)[-1]
    asks = line.startswith(b"? ")
    hidden = asks and tail.endswith(b":")
    if answers and asks and (hidden or tail.endswith(b"]")):
        pending = b""
        if hidden and not echo_off(fd):
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            sys.stdout.write(shown.decode().replace("\r", ""))
            sys.exit("the echo of a hidden prompt stayed on, and no answer was sent")
        os.write(fd, answers.pop(0).encode() + b"\n")
_, status = os.waitpid(pid, 0)
sys.stdout.write(shown.decode().replace("\r", ""))
sys.exit(os.waitstatus_to_exitcode(status))
