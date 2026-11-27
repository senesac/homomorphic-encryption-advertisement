"""Quiet client benchmark. Run: python -m scripts.time_client --runs 20."""

import argparse
import base64
import csv
from pathlib import Path
from time import perf_counter

import requests

from client.CKKSClientBackend import CKKSClientBackend
from ad_targeting.fake_data import new_random_source, random_interests
from ad_targeting.profile import build_profile

PHASES = (
    ("setup_seconds", "Keys + profile"),
    ("encrypt_seconds", "Serialize + encrypt"),
    ("request_seconds", "HTTP round trip"),
    ("decrypt_seconds", "Decode + decrypt + sort"),
)


def run_client(url, interests, timeout):
    """Execute client.py's workflow silently with fresh keys for each request.

    HTTP time includes JSON encoding, upload, server work, and full download.
    Total time includes all client work through sorting the decrypted scores.
    """
    start = perf_counter()
    client = CKKSClientBackend()
    profile = build_profile(interests)
    setup_end = perf_counter()

    public_context = client.public_context()
    encrypted_profile = client.encrypt_data(profile)
    body = {
        "context": base64.b64encode(public_context).decode("ascii"),
        "ciphertext": base64.b64encode(encrypted_profile).decode("ascii"),
    }
    encrypt_end = perf_counter()

    with requests.post(url, json=body, timeout=timeout) as response:
        response.raise_for_status()
        request_end = perf_counter()
        scores = [
            (ad["name"], float(client.decrypt_data(base64.b64decode(ad["score"]))[0]))
            for ad in response.json()
        ]
        scores.sort(key=lambda pair: pair[1], reverse=True)
        end = perf_counter()

    return {
        "setup_seconds": setup_end - start,
        "encrypt_seconds": encrypt_end - setup_end,
        "request_seconds": request_end - encrypt_end,
        "decrypt_seconds": end - request_end,
        "total_seconds": end - start,
    }


def save_results(rows, output, url):
    # Use a noninteractive backend so this also works on headless servers.
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.with_suffix(".csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=["run", *rows[0]])
        writer.writeheader()
        for run, row in enumerate(rows, 1):
            writer.writerow({"run": run, **row})

    runs = list(range(1, len(rows) + 1))
    fig, (total_ax, phases_ax) = plt.subplots(2, 1, figsize=(10, 8), layout="constrained")
    totals = [row["total_seconds"] for row in rows]
    mean = sum(totals) / len(totals)
    total_ax.plot(runs, totals, marker="o", label="Full client execution")
    total_ax.axhline(mean, color="tab:orange", linestyle="--", label=f"Mean: {mean:.3f} s")
    total_ax.set_title(f"Client request timing — {len(rows)} measured runs\n{url}")
    total_ax.set_ylabel("Seconds")
    total_ax.set_ylim(bottom=0)
    total_ax.legend()
    total_ax.grid(axis="y", alpha=0.25)

    bottom = [0.0] * len(rows)
    for key, label in PHASES:
        values = [row[key] for row in rows]
        phases_ax.bar(runs, values, bottom=bottom, label=label)
        bottom = [base + value for base, value in zip(bottom, values)]
    phases_ax.set_title("Time spent in each phase (fresh keys every run)")
    phases_ax.set_ylabel("Seconds")
    phases_ax.legend()
    for ax in (total_ax, phases_ax):
        ax.set_xlabel("Measured run")
        ax.set_xticks(runs[::max(1, len(runs) // 10)])
    fig.savefig(output.with_suffix(".png"), dpi=160)
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://localhost:9000")
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--warmup", type=int, default=1,
                        help="Unmeasured full client runs (default: 1)")
    parser.add_argument("--timeout", type=float, default=120,
                        help="HTTP connect/read timeout in seconds (default: 120)")
    parser.add_argument("--interests", nargs="+",
                        help="Use fixed interests instead of randomizing each run")
    parser.add_argument("--seed", type=int, default=None,
                        help="Optional seed for reproducible random interests")
    parser.add_argument("--output", type=Path, default=Path("results/client_timing"),
                        help="Output path stem for CSV and PNG files")
    args = parser.parse_args()
    if args.runs < 1 or args.warmup < 0 or args.timeout <= 0:
        parser.error("runs and timeout must be positive; warmup must be nonnegative")

    # Fail before sending requests if the plot dependency is missing.
    import matplotlib  # noqa: F401

    random_source = new_random_source(args.seed)

    def run_once():
        interests = args.interests or random_interests(random_source)
        return run_client(args.url, interests, args.timeout)

    try:
        print("warmup")
        for _ in range(args.warmup):
            run_once()

        rows = []
        for i in range(args.runs):
            rows.append(run_once())
            print(f"\r{i+1}/{args.runs}", end="")
        print("\ndone")
    except requests.RequestException as error:
        parser.exit(1, f"Request failed: {error}\nStart the server or check --url.\n")
    save_results(rows, args.output, args.url)


if __name__ == "__main__":
    main()
