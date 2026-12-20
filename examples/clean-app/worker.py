"""Background worker for clean-app."""

import os


def run_worker() -> None:
    max_workers = int(os.getenv("MAX_WORKERS", "4"))
    database_url = os.environ["DATABASE_URL"]
    print(f"Starting {max_workers} workers against {database_url.split('@')[-1]}")


if __name__ == "__main__":
    run_worker()
