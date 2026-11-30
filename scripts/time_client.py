"""Compare CKKS, BFV, Paillier, OU, ElGamal, and plaintext clients. Run: python -m scripts.time_client --runs 20."""

import argparse
import base64
import csv
import json
from pathlib import Path
from statistics import mean, median
from time import perf_counter

import numpy as np
import requests

from ad_targeting.fake_data import new_random_source, random_interests
from ad_targeting.profile import build_profile
from ad_targeting.settings import FIXED_SCALE, CATEGORIES
from client.encryption.BFVClient import BFVClientBackend
from client.encryption.CKKSClient import CKKSClientBackend
from client.encryption.ElGamalClient import ElGamalClientBackend
from client.encryption.PlaintextClient import PlaintextClientBackend
from server.ad_scores import ads

BACKENDS = {
    "CKKS": CKKSClientBackend,
    "BFV": BFVClientBackend,
    #"Paillier": PaillierClientBackend,
    #"OU": OUClientBackend,
    "ElGamal": ElGamalClientBackend,
    "Plaintext": PlaintextClientBackend,
}
PHASES = (
    ("setup_seconds", "Client setup + profile (keys for HE)"),
    ("context_seconds", "Serialize public context"),
    ("encrypt_seconds", "Encode + serialize + Base64 (encrypt for HE)"),
    ("request_seconds", "HTTP round trip"),
    ("decrypt_seconds", "Decode + sort (decrypt for HE)"),
)


def run_client(url, interests, timeout, scheme, client=None):
    """Measure a request, creating fresh keys unless an existing client is supplied.

    HTTP time includes JSON encoding, upload, server work, and full download.
    Total time includes all client work through sorting the decrypted scores.
    Server loading/scoring times are subsets of HTTP time, not extra phases.
    Scoring includes plaintext encoding and response serialization.
    """
    start = perf_counter()
    if client is None:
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

    expected_names = {ad["name"] for ad in ads}
    score_map = dict(scores)
    if len(scores) != len(expected_names) or score_map.keys() != expected_names:
        raise ValueError("Server returned a different ad set from server/ad_scores.py")
    if not all(np.isfinite(value) for value in score_map.values()):
        raise ValueError(f"{scheme} returned a non-finite score")
    top_ad = scores[0][0]
    return {
        "scheme": scheme,
        "interests": json.dumps(interests),
        "parameters": json.dumps(getattr(client, "parameters", {}), sort_keys=True),
        "encoding_scale": FIXED_SCALE if scheme in ("BFV", "OU", "ElGamal") else "",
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
        "top_ad": top_ad,
    }


def run_pair(url, interests, timeout, pair_index, clients=None):
    # Rotate all schemes through each position; use identical interests per run.
    schemes = list(BACKENDS)
    offset = pair_index % len(schemes)
    schemes = schemes[offset:] + schemes[:offset]
    results = {
        scheme: run_client(
            url, interests, timeout, scheme,
            client=None if clients is None else clients[scheme],
        )
        for scheme in schemes
    }
    agreement = results["CKKS"]["top_ad"] == results["BFV"]["top_ad"]
    return [
        {
            "run": pair_index + 1,
            **results[scheme],
            "top_agreement": agreement,
        }
        for scheme in schemes
    ]


def save_results(rows, output, url, *, reuse_keys=False):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    output.parent.mkdir(parents=True, exist_ok=True)
    with output.with_suffix(".csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    fig, (total_ax, phases_ax) = plt.subplots(
        2, 1, figsize=(10, 8), layout="constrained"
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
    key_description = "reused HE keys; initial setup excluded" if reuse_keys else "fresh HE keys each time"
    total_ax.set_title(
        f"{' vs '.join(BACKENDS)} — {len(rows) // len(BACKENDS)} matched runs"
        f", {key_description}\n{url}"
    )
    total_ax.set_ylabel("Total seconds")
    total_ax.legend()
    schemes = list(BACKENDS)
    bottom = [0.0] * len(schemes)
    for key, label in PHASES:
        if reuse_keys and key == "setup_seconds":
            label = "Build profile (initial client setup excluded)"
        values = [mean(row[key] for row in grouped[scheme]) for scheme in schemes]
        phases_ax.bar(schemes, values, bottom=bottom, label=label)
        bottom = [base + value for base, value in zip(bottom, values)]
    phases_ax.set_title("Mean time spent in each phase")
    phases_ax.set_ylabel("Seconds")
    phases_ax.legend()
    total_ax.set_xlabel("Matched run")
    total_ax.set_xticks(runs[::max(1, len(runs) // 10)])
    for ax in (total_ax, phases_ax):
        ax.set_ylim(bottom=0)
        ax.grid(axis="y", alpha=0.25)
    fig.savefig(output.with_suffix(".png"), dpi=160)
    plt.close(fig)


def print_summary(rows, *, reuse_keys=False):
    if reuse_keys:
        print("\nReused HE keys; initial client setup excluded from request totals.")
        print("One-time client setup (seconds; also recorded as initial_setup_seconds):")
        for scheme in BACKENDS:
            row = next(row for row in rows if row["scheme"] == scheme)
            print(f"  {scheme:<9} {row['initial_setup_seconds']:.6f}")
        print("Public contexts are serialized, sent, and loaded on every request.")
    else:
        print("\nFresh HE keys each run; plaintext has no keys.")
    print("Times in seconds. HTTP includes server timings.")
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
    print(f"CKKS/BFV selected-ad agreement: {agreement:.1%}")
    for scheme in (name for name in BACKENDS if name != "Plaintext"):
        differences = [
            pair[scheme]["total_seconds"] - pair["Plaintext"]["total_seconds"]
            for pair in paired.values()
        ]
        print(
            f"Median matched total difference ({scheme} - Plaintext): "
            f"{median(differences):+.4f} s"
        )
    print("Server scoring includes weight encoding, dot products, and response serialization.")
    print("Results compare the displayed parameter sets, which differ between schemes.")


def main(*, reuse_keys=False):
    description = (
        "Compare all schemes using one client/key pair per scheme across warmup and measured runs. "
        "Initial setup is reported separately; public contexts are sent on every request."
        if reuse_keys else __doc__
    )
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--url", default="http://localhost:9000")
    parser.add_argument("--runs", type=int, default=20, help="Measured runs of all schemes (default: 20)")
    parser.add_argument("--warmup", type=int, default=1,
                        help="Unmeasured runs of all schemes (default: 1)")
    parser.add_argument("--timeout", type=float, default=120,
                        help="HTTP connect/read timeout in seconds (default: 120)")
    parser.add_argument("--interests", nargs="+", choices=CATEGORIES,
                        help="Use fixed interests instead of randomizing each pair")
    parser.add_argument("--seed", type=int, default=None,
                        help="Optional seed for reproducible random interests")
    parser.add_argument("--output", type=Path, default=Path("results/client_timing_reused_keys" if reuse_keys else "results/client_timing"),
                        help="Output path stem for comparison CSV and PNG files")
    args = parser.parse_args()
    if args.runs < 1 or args.warmup < 0 or not np.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("runs and timeout must be positive; warmup must be nonnegative")

    # Fail before timing other schemes if the HEU environment is unavailable.
    from ad_targeting.heu import get_heu
    try:
        get_heu()
    except RuntimeError as error:
        parser.exit(1, f"{error}\n")

    # Fail before sending requests if the plot dependency is missing.
    import matplotlib  # noqa: F401

    random_source = new_random_source(args.seed)
    warmup_source = new_random_source(args.seed)
    clients = None
    initial_setup = {}
    if reuse_keys:
        clients = {}
        print("Creating one client per scheme (excluded from request totals)", flush=True)
        for scheme, factory in BACKENDS.items():
            start = perf_counter()
            clients[scheme] = factory()
            initial_setup[scheme] = perf_counter() - start

    rows = []
    try:
        print("warmup (all schemes)")
        for i in range(args.warmup):
            interests = args.interests or random_interests(warmup_source)
            run_pair(args.url, interests, args.timeout, i, clients=clients)
        for i in range(args.runs):
            interests = args.interests or random_interests(random_source)
            rows.extend(run_pair(args.url, interests, args.timeout, i, clients=clients))
            print(f"\r{i + 1}/{args.runs} matched runs", end="", flush=True)
        print("\ndone")
    except requests.RequestException as error:
        parser.exit(
            1, f"Request failed: {error}\n"
            "Start/restart the server with python -m server.server or check --url.\n"
        )
    except ValueError as error:
        parser.exit(1, f"Invalid benchmark response: {error}\n")
    if reuse_keys:
        for row in rows:
            row["key_mode"] = "reused"
            row["initial_setup_seconds"] = initial_setup[row["scheme"]]
    save_results(rows, args.output, args.url, reuse_keys=reuse_keys)
    print_summary(rows, reuse_keys=reuse_keys)
    print(f"Saved {args.output.with_suffix('.csv')} and {args.output.with_suffix('.png')}")


if __name__ == "__main__":
    main()
