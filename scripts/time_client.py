"""Compare CKKS and BFV clients. Run: python -m scripts.time_client --runs 20."""

import argparse
import base64
import csv
import json
from pathlib import Path
from statistics import mean, median
from time import perf_counter

import numpy as np
import requests

from client.BFVClientBackend import BFVClientBackend
from client.CKKSClientBackend import CKKSClientBackend
from ad_targeting.fake_data import new_random_source, random_interests
from ad_targeting.profile import build_profile
from ad_targeting.settings import BFV_SCALE, CATEGORIES
from server.ad_scores import ads

BACKENDS = {"CKKS": CKKSClientBackend, "BFV": BFVClientBackend}
PHASES = (
    ("setup_seconds", "Keys + profile"),
    ("context_seconds", "Serialize public context"),
    ("encrypt_seconds", "Encode + encrypt + serialize + Base64"),
    ("request_seconds", "HTTP round trip"),
    ("decrypt_seconds", "Decode + decrypt + sort"),
)


def run_client(url, interests, timeout, scheme):
    """Use fresh keys; exclude plaintext accuracy checks from measured time.

    HTTP time includes JSON encoding, upload, server work, and full download.
    Total time includes all client work through sorting the decrypted scores.
    Server loading/scoring times are subsets of HTTP time, not extra phases.
    Scoring includes plaintext encoding and response serialization.
    """
    start = perf_counter()
    client = BACKENDS[scheme]()
    profile = build_profile(interests)
    setup_end = perf_counter()

    public_context = client.public_context()
    context_end = perf_counter()
    encrypted_profile = client.encrypt_data(profile)
    body = {
        "scheme": scheme,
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
        response_bytes = len(response.content)
        server_timings = {}
        for key, header in (
            ("server_load_seconds", "X-Load-Seconds"),
            ("server_score_seconds", "X-Score-Seconds"),
        ):
            value = response.headers.get(header)
            if value is None:
                server_timings[key] = ""
            else:
                seconds = float(value)
                if not np.isfinite(seconds) or seconds < 0:
                    raise ValueError(f"Invalid {header} timing header")
                server_timings[key] = seconds

    reference = {ad["name"]: float(np.dot(profile, ad["scores"])) for ad in ads}
    score_map = dict(scores)
    if len(scores) != len(reference) or score_map.keys() != reference.keys():
        raise ValueError("Server returned a different ad set from server/ad_scores.py")
    if not all(np.isfinite(value) for value in score_map.values()):
        raise ValueError(f"{scheme} returned a non-finite score")
    errors = [abs(score_map[name] - expected) for name, expected in reference.items()]
    top_ad = scores[0][0]
    return {
        "scheme": scheme,
        "interests": json.dumps(interests),
        "parameters": json.dumps(client.parameters, sort_keys=True),
        "encoding_scale": BFV_SCALE if scheme == "BFV" else "",
        "setup_seconds": setup_end - start,
        "context_seconds": context_end - setup_end,
        "encrypt_seconds": encrypt_end - context_end,
        "request_seconds": request_end - encrypt_end,
        "decrypt_seconds": end - request_end,
        "total_seconds": end - start,
        **server_timings,
        "public_context_bytes": len(public_context),
        "ciphertext_bytes": len(encrypted_profile),
        "response_bytes": response_bytes,
        "max_abs_error": max(errors),
        "mean_abs_error": mean(errors),
        "top_ad": top_ad,
        # Any ad tied for the best plaintext score counts as correct.
        "top_matches_plaintext": bool(np.isclose(
            reference[top_ad], max(reference.values()), rtol=0, atol=1e-12
        )),
    }, score_map


def run_pair(url, interests, timeout, pair_index):
    # Alternate order to reduce systematic effects from always running one first.
    schemes = ("CKKS", "BFV") if pair_index % 2 == 0 else ("BFV", "CKKS")
    results = {
        scheme: run_client(url, interests, timeout, scheme)
        for scheme in schemes
    }
    ckks_scores = results["CKKS"][1]
    bfv_scores = results["BFV"][1]
    gap = max(abs(ckks_scores[name] - bfv_scores[name]) for name in ckks_scores)
    agreement = results["CKKS"][0]["top_ad"] == results["BFV"][0]["top_ad"]
    return [
        {
            "run": pair_index + 1,
            **results[scheme][0],
            "top_agreement": agreement,
            "max_scheme_score_gap": gap,
        }
        for scheme in schemes
    ]


def save_results(rows, output, url):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.with_suffix(".csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    fig, (total_ax, phases_ax, error_ax) = plt.subplots(
        3, 1, figsize=(10, 11), layout="constrained"
    )
    grouped = {
        scheme: [row for row in rows if row["scheme"] == scheme]
        for scheme in BACKENDS
    }
    for scheme, scheme_rows in grouped.items():
        runs = [row["run"] for row in scheme_rows]
        total_ax.plot(
            runs, [row["total_seconds"] for row in scheme_rows],
            marker="o", label=scheme,
        )
        error_ax.plot(
            runs, [row["max_abs_error"] for row in scheme_rows],
            marker="o", label=scheme,
        )
    total_ax.set_title(
        f"CKKS vs BFV — {len(rows) // 2} paired runs, fresh keys each time\n{url}"
    )
    total_ax.set_ylabel("Total seconds")
    total_ax.legend()
    error_ax.set_title("Maximum score error against the original plaintext dot product")
    error_ax.set_ylabel("Absolute error")
    error_ax.legend()
    schemes = list(BACKENDS)
    bottom = [0.0] * len(schemes)
    for key, label in PHASES:
        values = [mean(row[key] for row in grouped[scheme]) for scheme in schemes]
        phases_ax.bar(schemes, values, bottom=bottom, label=label)
        bottom = [base + value for base, value in zip(bottom, values)]
    phases_ax.set_title("Mean time spent in each phase")
    phases_ax.set_ylabel("Seconds")
    phases_ax.legend()
    for ax in (total_ax, error_ax):
        ax.set_xlabel("Paired run")
        ax.set_xticks(runs[::max(1, len(runs) // 10)])
    for ax in (total_ax, phases_ax, error_ax):
        ax.set_ylim(bottom=0)
        ax.grid(axis="y", alpha=0.25)
    fig.savefig(output.with_suffix(".png"), dpi=160)
    plt.close(fig)


def print_summary(rows):
    print("\nFresh keys each run; times in seconds. HTTP includes server timings.")
    print("Scheme   Mean total  Median total  P95 total  Median HTTP  Load/server  Score/server")
    for scheme in BACKENDS:
        selected = [row for row in rows if row["scheme"] == scheme]
        totals = [row["total_seconds"] for row in selected]
        http = median(row["request_seconds"] for row in selected)
        server = []
        for key in ("server_load_seconds", "server_score_seconds"):
            values = [row[key] for row in selected if row[key] != ""]
            server.append(f"{median(values):.4f}" if len(values) == len(selected) else "n/a")
        print(
            f"{scheme:<8} {mean(totals):>10.4f}  {median(totals):>12.4f}"
            f"  {np.percentile(totals, 95):>9.4f}  {http:>11.4f}"
            f"  {server[0]:>11}  {server[1]:>12}"
        )
        error = max(row["max_abs_error"] for row in selected)
        accuracy = mean(row["top_matches_plaintext"] for row in selected)
        print(f"         Maximum score error: {error:.6g}; best-ad accuracy: {accuracy:.1%}")
        print(f"         Parameters: {selected[0]['parameters']}")
    paired = {}
    for row in rows:
        paired.setdefault(row["run"], {})[row["scheme"]] = row
    differences = [
        pair["BFV"]["total_seconds"] - pair["CKKS"]["total_seconds"]
        for pair in paired.values()
    ]
    print(f"Median paired total difference (BFV - CKKS): {median(differences):+.4f} s")
    ckks = [pair["CKKS"] for pair in paired.values()]
    agreement = mean(row["top_agreement"] for row in ckks)
    gap = max(row["max_scheme_score_gap"] for row in ckks)
    print(f"CKKS/BFV selected-ad agreement: {agreement:.1%}")
    print(f"Maximum CKKS/BFV score difference: {gap:.6g}")
    print("Accuracy uses the local server/ad_scores.py; the server must use the same ads.")
    print("Server scoring includes weight encoding, dot products, and response serialization.")
    print("Results compare the displayed parameter sets, which differ between schemes.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://localhost:9000")
    parser.add_argument("--runs", type=int, default=20, help="Measured pairs (default: 20)")
    parser.add_argument("--warmup", type=int, default=1,
                        help="Unmeasured pairs (default: 1)")
    parser.add_argument("--timeout", type=float, default=120,
                        help="HTTP connect/read timeout in seconds (default: 120)")
    parser.add_argument("--interests", nargs="+", choices=CATEGORIES,
                        help="Use fixed interests instead of randomizing each pair")
    parser.add_argument("--seed", type=int, default=None,
                        help="Optional seed for reproducible random interests")
    parser.add_argument("--output", type=Path, default=Path("results/client_timing"),
                        help="Output path stem for comparison CSV and PNG files")
    args = parser.parse_args()
    if args.runs < 1 or args.warmup < 0 or not np.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("runs and timeout must be positive; warmup must be nonnegative")

    # Fail before sending requests if the plot dependency is missing.
    import matplotlib  # noqa: F401

    random_source = new_random_source(args.seed)
    warmup_source = new_random_source(args.seed)
    rows = []
    try:
        print("warmup (both schemes)")
        for i in range(args.warmup):
            interests = args.interests or random_interests(warmup_source)
            run_pair(args.url, interests, args.timeout, i)
        for i in range(args.runs):
            interests = args.interests or random_interests(random_source)
            rows.extend(run_pair(args.url, interests, args.timeout, i))
            print(f"\r{i + 1}/{args.runs} pairs", end="", flush=True)
        print("\ndone")
    except requests.RequestException as error:
        parser.exit(
            1, f"Request failed: {error}\n"
            "Start/restart the server with python -m server.server or check --url.\n"
        )
    except ValueError as error:
        parser.exit(1, f"Invalid benchmark response: {error}\n")
    save_results(rows, args.output, args.url)
    print_summary(rows)
    print(f"Saved {args.output.with_suffix('.csv')} and {args.output.with_suffix('.png')}")


if __name__ == "__main__":
    main()
