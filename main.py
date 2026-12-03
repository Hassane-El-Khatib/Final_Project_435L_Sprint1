"""Start every SIDRMS service that exists in the services folder.

Usage: python main.py                    start all nine services (stop everything with Ctrl+C)
       python main.py users assets       start only the services named on the command line
       python main.py --without users    start all services except the ones named
"""

import subprocess
import sys
import time
from pathlib import Path

from common.config import PORTS

BASE_DIR = Path(__file__).resolve().parent


def selected_services(arguments):
    """Return the service names to start, from the command-line arguments."""
    unknown = [name for name in arguments if name != "--without" and name not in PORTS]
    if unknown:
        sys.exit(f"Unknown service(s): {', '.join(unknown)}. Choose from: {', '.join(PORTS)}")
    if arguments and arguments[0] == "--without":
        return [name for name in PORTS if name not in arguments[1:]]
    return arguments or list(PORTS)


def main():
    """Launch each available service in its own process and stop them all on Ctrl+C."""
    processes = []
    wanted = selected_services(sys.argv[1:])
    for name, port in PORTS.items():
        if name not in wanted:
            print(f"  {name:<16} not started")
            continue
        if not (BASE_DIR / "services" / name / "app.py").exists():
            print(f"  {name:<16} skipped (not implemented yet)")
            continue
        process = subprocess.Popen([sys.executable, "-m", f"services.{name}.app"], cwd=BASE_DIR)
        processes.append((name, process))
        print(f"  {name:<16} running on http://127.0.0.1:{port}")

    if not processes:
        sys.exit("No services found.")
    print("All available services started. Press Ctrl+C to stop.")

    try:
        while True:
            for name, process in list(processes):
                if process.poll() is not None:
                    print(f"  {name} stopped unexpectedly (exit code {process.returncode})")
                    processes.remove((name, process))
            if not processes:
                break
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping services...")
    finally:
        for _, process in processes:
            process.terminate()
        for _, process in processes:
            process.wait()


if __name__ == "__main__":
    main()
