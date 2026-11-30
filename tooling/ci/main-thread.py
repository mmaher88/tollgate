#!/usr/bin/env python3
"""Reads what `sample` or lldb's `thread backtrace all` wrote about a running app and says
whether its main thread is waiting for events.

    main-thread.py <file>           prints "waiting", "busy" or "unknown"
    main-thread.py --show <file>    prints the main thread's stack

screens.sh uses it to tell an app that is up from one that never gets round to drawing.
"""
import re
import sys


def main_thread(text):
    """The main thread's part of the text, and which tool wrote it."""
    # sample: a call graph, each thread under a heading with its number of samples.
    match = re.search(r"^\s*(\d+) Thread_\w+[^\n]*com\.apple\.main-thread[^\n]*\n(.*?)(?=^\s*\d+ Thread_|\Z)",
                      text, re.S | re.M)
    if match:
        return "sample", int(match.group(1)), match.group(2)
    # lldb: "* thread #1, queue = 'com.apple.main-thread'" and its frames.
    match = re.search(r"^\*? *thread #1\b[^\n]*\n(.*?)(?=^\*? *thread #\d|\Z)", text, re.S | re.M)
    if match:
        return "lldb", 0, match.group(1)
    return None, 0, ""


def state(text):
    tool, total, stack = main_thread(text)
    if tool == "sample":
        waiting = max([int(n) for n in re.findall(r"(\d+) mach_msg2?_trap", stack)] or [0])
        return "waiting" if total and waiting >= total * 0.7 else "busy"
    if tool == "lldb":
        frames = stack.strip().splitlines()[:3]
        return "waiting" if any("mach_msg" in frame for frame in frames) else "busy"
    return "unknown"


def main():
    show = "--show" in sys.argv
    path = [a for a in sys.argv[1:] if a != "--show"][0]
    try:
        text = open(path, errors="replace").read()
    except OSError:
        print("unknown")
        return
    if show:
        _, _, stack = main_thread(text)
        print("\n".join(line[:230] for line in stack.splitlines()[:160]))
    else:
        print(state(text))


if __name__ == "__main__":
    main()
