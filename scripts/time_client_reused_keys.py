"""Compare clients while reusing keys across warmup and measured requests.

Run: python -m scripts.time_client_reused_keys --runs 20
Uses the same options as scripts.time_client, with separate default output files.
"""

from scripts.time_client import main as benchmark_main


def main():
    benchmark_main(reuse_keys=True)


if __name__ == "__main__":
    main()
