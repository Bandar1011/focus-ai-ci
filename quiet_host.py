"""Stop desktop services on a hosted macOS runner so a Simulator fits in its 7 GB of memory.

The runner signs in to a full desktop that no check uses. A booted Simulator then exhausts memory,
which stalls tests until they time out or GitHub loses the runner. Only the runner's own desktop
agents and indexing stop here; the isolated account keeps its separate services and stock Simulator.
"""
import os
import platform
import re
import subprocess

SYSTEM = ["com.apple.metadata.mds", "com.apple.spindump", "com.apple.tailspind",
          "com.apple.softwareupdated", "com.apple.backupd"]
# Shared plumbing for preferences, trust, app registration, fonts and developer tools.
KEEP = re.compile(r"cfprefsd|secd|securityd|trustd|distnoted|lsd|pboard|CoreSimulator|coreservices|runningboard|"
                  r"usernoted|containermanager|tccd|fontd|WindowServer|nsurl|XprotectFramework")


def desktop_agents(listing):
    """Running Apple agents from `launchctl list`, never the runner's own service."""
    rows = [line.split("\t") for line in listing.splitlines()]
    return [row[2] for row in rows if len(row) == 3 and row[0].isdecimal()
            and row[2].startswith("com.apple.") and not KEEP.search(row[2])]


def run(*command):
    try:
        return subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              stdin=subprocess.DEVNULL, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def main():
    if (platform.system() != "Darwin" or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise SystemExit("Desktop services are only stopped on ephemeral GitHub-hosted Macs.")
    run("sudo", "-n", "mdutil", "-a", "-i", "off")
    stopped = sum(run("sudo", "-n", "launchctl", "bootout", "system/" + name) for name in SYSTEM)
    listing = subprocess.run(["launchctl", "list"], capture_output=True, text=True, timeout=30).stdout
    agents = desktop_agents(listing)
    stopped += sum(run("launchctl", "bootout", f"gui/{os.getuid()}/{name}") for name in agents)
    print(f"Stopped {stopped} of {len(SYSTEM) + len(agents)} unused desktop services.")


if __name__ == "__main__":
    main()
