"""
ReconMind engine entry point.

    python3 -m reconmind.web

Kept for compatibility: it opens the ReconMind desktop app, exactly like the
`reconmind` command and the app menu entry (reconmind/desktop.py). ReconMind is
a desktop application and never opens in a web browser.
"""

import sys


def main(argv=None):
    from reconmind import desktop
    return desktop.main(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
