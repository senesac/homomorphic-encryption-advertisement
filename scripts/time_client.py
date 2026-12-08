import argparse
import base64
import csv
from pathlib import Path
from statistics import mean
from time import perf_counter

import requests

from ad_targeting.fake_data import new_random_source, random_interests
from ad_targeting.profile import build_profile
from client.encryption.BFVClient import BFVClient
from client.encryption.CKKSClient import CKKSClient
from client.encryption.ElGamalClient import ElGamalClient
from client.encryption.KyberClient import KyberClient
from client.encryption.OUClient import OUClient
from client.encryption.PaillierClient import PaillierClient
from client.encryption.PlaintextClient import PlaintextClient
from client.encryption.RegevClient import RegevClient

BACKENDS = {
    "CKKS": CKKSClient,
    "BFV": BFVClient,
    "Paillier": PaillierClient,
    "OU": OUClient,
    "ElGamal": ElGamalClient,
    "Kyber": KyberClient,
    "Regev": RegevClient,
    "Plaintext": PlaintextClient,
}
PHASES = (
    ("setup_seconds", "Client setup + profile + key generation"),
    ("context_seconds", "Serialize public context"),
    ("encrypt_seconds", "Encode + serialize + Base64 + encryption"),
    ("request_seconds", "HTTP round trip"),
    ("decrypt_seconds", "Decode + sort + decryption"),
)

def runClient(url, interests, timeout, scheme, client=None):
    start = perf_counter() # start timing

    if client is None:
        client = BACKENDS[scheme]()
    profile = build_profile(interests)

    profile_end = perf_counter() # end of client setup and profile construction

    public_context = client.public_context()

    context_end = perf_counter() # end of context

    encrypted_profile = client.encrypt_data(profile)
    body = {
        "scheme": scheme,
        "context": base64.b64encode(public_context).decode("ascii"),
        "ciphertext": base64.b64encode(encrypted_profile).decode("ascii")
    }

    encryption_end = perf_counter() # end of encryption

    req = requests.post(url, json=body, timeout=timeout)
    req.raise_for_status()

    req_end = perf_counter() # end of the server response

    scores = []
    for ad in req.json():
        encrypted_bytes = base64.b64decode(ad["score"])
        score = client.decrypt_data(encrypted_bytes)[0]
        score_pair = [ad["name"], float(score)]
        scores.append(score_pair)

    scores.sort(key=lambda x: x[1], reverse=True)

    end = perf_counter()

    return {
        "scheme": scheme,
        "setup_seconds": profile_end - start,
        "context_seconds": context_end - profile_end,
        "encrypt_seconds": encryption_end - context_end,
        "request_seconds": req_end - encryption_end,
        "decrypt_seconds": end - req_end,
        "total_seconds": end - start,
        "public_context_size": len(public_context),
        "ciphertext_size": len(encrypted_profile),
        "response_size": len(req.content)
    }

def save(path, data):
    output_path = path
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=list(data[0]))
        writer.writeheader()
        writer.writerows(data)

    print(f"\nSaved results to {output_path}")

def plot(path, data, url=None):
    """Save total timings and mean phase timings as a two-panel PNG."""
    from matplotlib.figure import Figure

    if not data:
        raise ValueError("At least one timing result is required to plot.")

    output_path = Path(path).with_suffix(".png")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    grouped = {}
    for row in data:
        grouped.setdefault(row["scheme"], []).append(row)

    figure = Figure(figsize=(16, 12), layout="constrained")
    total_axes, phase_axes = figure.subplots(2, 1)

    for scheme, rows in grouped.items():
        ordered = sorted(rows, key=lambda row: row["run"])
        total_axes.plot(
            [row["run"] for row in ordered],
            [row["total_seconds"] for row in ordered],
            marker="o",
            label=scheme,
        )

    reused_keys = all(row.get("key_mode") == "reused" for row in data)
    key_description = "reused keys; initial setup excluded" if reused_keys else "fresh keys each run"
    title = " vs ".join(grouped) + " — " + key_description
    if url:
        title += f"\n{url}"
    total_axes.set_title(title)
    total_axes.set_xlabel("Measured run")
    total_axes.set_ylabel("Total seconds")
    total_axes.legend(loc="best")

    schemes = list(grouped)
    bottoms = [0.0] * len(schemes)
    for key, label in PHASES:
        if key == "setup_seconds" and reused_keys:
            label = "Build profile (initial client setup excluded)"
        averages = [mean(row[key] for row in grouped[scheme]) for scheme in schemes]
        phase_axes.bar(schemes, averages, bottom=bottoms, label=label)
        bottoms = [bottom + value for bottom, value in zip(bottoms, averages)]

    phase_axes.set_title("Mean time spent in each phase")
    phase_axes.set_ylabel("Seconds")
    phase_axes.legend(loc="best")

    for axes in (total_axes, phase_axes):
        axes.set_ylim(bottom=0)
        axes.set_axisbelow(True)
        axes.grid(axis="y", alpha=0.3)

    figure.savefig(output_path, dpi=150)
    print(f"Saved plot to {output_path}")
    return output_path

def plot_sizes(path, data, url=None):
    """Save mean serialized context, ciphertext, and response sizes by scheme."""
    from matplotlib.figure import Figure
    from matplotlib.ticker import FuncFormatter

    def format_size(size, position=None):
        for unit in ("B", "KB", "MB", "GB"):
            if abs(size) < 1000 or unit == "GB":
                value = f"{size:.2f}".rstrip("0").rstrip(".")
                return f"{value} {unit}"
            size /= 1000

    if not data:
        raise ValueError("At least one result is required to plot sizes.")

    output_path = Path(path).with_suffix("")
    output_path = output_path.with_name(output_path.name + "_sizes.png")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    grouped = {}
    for row in data:
        grouped.setdefault(row["scheme"], []).append(row)

    schemes = list(grouped)
    metrics = (
        ("public_context_size", "Public context"),
        ("ciphertext_size", "Ciphertext"),
        ("response_size", "Server response"),
    )
    figure = Figure(figsize=(12, 7), layout="constrained")
    axes = figure.subplots()
    width = 0.25

    for index, (key, label) in enumerate(metrics):
        averages = [mean(row[key] for row in grouped[scheme]) for scheme in schemes]
        positions = [position + (index - 1) * width for position in range(len(schemes))]
        bars = axes.bar(positions, averages, width=width, label=label)
        axes.bar_label(bars, labels=[format_size(value) for value in averages], padding=4, fontsize=9)

    title = "Mean context, ciphertext, and server response sizes"
    if url:
        title += f"\n{url}"
    axes.set_title(title)
    axes.set_xticks(range(len(schemes)), schemes)
    axes.set_xlabel("Scheme")
    axes.set_ylabel("Mean size (symmetric log scale)")
    # Keep zero-byte contexts visible on the scale while comparing large payloads.
    axes.set_yscale("symlog", linthresh=1)
    axes.yaxis.set_major_formatter(FuncFormatter(format_size))
    axes.set_ylim(bottom=0)
    axes.margins(y=0.2)
    axes.set_axisbelow(True)
    axes.grid(axis="y", alpha=0.3)
    axes.legend()
    figure.supxlabel(
        "Context and ciphertext: serialized bytes before Base64. "
        "Response: JSON body bytes. 1 KB = 1,000 B; 1 MB = 1,000 KB.",
        fontsize=9,
    )

    figure.savefig(output_path, dpi=150)
    print(f"Saved size plot to {output_path}")
    return output_path

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--runs", type=int, default=25)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--reuse_keys", action="store_true")
    parser.add_argument("--output", type=Path, default=Path("results/client_timing"))
    parser.add_argument("--url", type=str, default="http://127.0.0.1:9000")
    args = parser.parse_args()

    if args.runs < 1 or args.warmup < 0:
        parser.error("runs needs to be at least 1; warmup has to be at least 0")

    random_source = new_random_source(args.seed)
    warmup_source = new_random_source(args.seed)

    rows = []

    try:
        for scheme, factory in BACKENDS.items():
            client = None
            initial_setup_seconds = 0.0

            if args.reuse_keys:
                start = perf_counter()
                client = factory()
                initial_setup_seconds = perf_counter() - start

            print("warming up scheme:", scheme)
            for i in range(args.warmup):
                print(f"\r{i+1} / {args.warmup}", end="", flush=True)
                runClient(args.url, random_interests(warmup_source), 30, scheme, client=client)

            print("\nwarmup done")

            for i in range(args.runs):
                result = runClient(args.url, random_interests(random_source), 30, scheme, client=client)
                rows.append({"run": i + 1,
                             "key_mode": "reused" if args.reuse_keys else "fresh",
                             "initial_setup_seconds": initial_setup_seconds,
                             **result})
                print(f"\r{i+1} / {args.runs}", end="", flush=True)

            print(f"\n{scheme} done\n")

    except requests.RequestException as e:
        parser.exit(1, f"Request failed: {e}")

    save(args.output.with_suffix(".csv"), rows)
    plot(args.output, rows, url=args.url)
    plot_sizes(args.output, rows, url=args.url)

if __name__ == "__main__":
    main()
