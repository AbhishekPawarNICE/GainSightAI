import time
import random
import os

def simulate_live_logs(source_log, dest_log, max_delay=1.0):
    """
    Reads logs from source_log line by line and writes them to dest_log
    with a randomized delay between lines to simulate live Apache logs.
    """

    with open(source_log, "r") as src, open(dest_log, "a") as dst:
        for line in src:
            dst.write(line)
            dst.flush()          # ensure line appears immediately
            print(line, end='')  # optional: also print to console
            time.sleep(random.uniform(0.1, max_delay))    # randomized delay


def cleanup_file(filepath):
    """Remove the file if it exists."""
    if os.path.exists(filepath):
        os.remove(filepath)
        print(f"\nCleaned up {filepath}")


if __name__ == "__main__":
    dest_file = "live_apache.log"
    
    try:
        simulate_live_logs(
            source_log="apache_access.2025.12.11.log",
            dest_log=dest_file,
            max_delay=1.0  # maximum delay in seconds
        )
    finally:
        cleanup_file(dest_file)
