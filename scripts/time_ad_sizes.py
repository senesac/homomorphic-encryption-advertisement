import argparse
import runpy
from contextlib import contextmanager
from http.server import HTTPServer
from multiprocessing import get_context
from pathlib import Path
from statistics import mean
from tempfile import TemporaryDirectory
from time import perf_counter

from ad_targeting.fake_data import new_random_source, random_interests
from client.encryption.BFVClient import BFVClient
from client.encryption.CKKSClient import CKKSClient
from client.encryption.ElGamalClient import ElGamalClient
from client.encryption.OUClient import OUClient
from client.encryption.PaillierClient import PaillierClient
from client.encryption.PlaintextClient import PlaintextClient
from scripts.generate_ads import generate_ads
from scripts.time_client import runClient, save
from server.encryption.KyberServer import KyberServer

BACKENDS = {
    "CKKS": CKKSClient,
    "BFV": BFVClient,
    "Paillier": PaillierClient,
    "OU": OUClient,
    "ElGamal": ElGamalClient,
    "Kyber": KyberServer,
    "Plaintext": PlaintextClient,
}


def serve(ads_path, schemes, ready):
    from server import ad_ciphertext_handler as handler
    from server.encryption.ElGamalServer import ElGamalServer
    from server.encryption.PlaintextServer import PlaintextServer
    from server.encryption.BFVServer import BFVServer
    from server.encryption.CKKSServer import CKKS
    from server.encryption.OUServer import OUServer
    from server.encryption.PaillierServer import PaillierServer
    from server.encryption.KyberServer import KyberServer

    factories = {
        "CKKS": CKKS,
        "BFV": BFVServer,
        "Paillier": PaillierServer,
        "OU": OUServer,
        "ElGamal": ElGamalServer,
        "Kyber": KyberServer,
        "Plaintext": PlaintextServer,
    }
    handler.ads = runpy.run_path(str(ads_path))["ads"]
    with HTTPServer(("127.0.0.1", 0), handler.AdCiphertextHandler) as server:
        server.encryption_backends = {
            scheme: factories[scheme]() for scheme in schemes
        }
        server.encryption_backend = server.encryption_backends[schemes[0]]
        ready.send(server.server_port)
        ready.close()
        server.serve_forever()


@contextmanager
def benchmark_server(ads_path, schemes):
    context = get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=serve, args=(ads_path, schemes, sender))
    process.start()
    sender.close()
    try:
        if not receiver.poll(60):
            raise RuntimeError("Benchmark server did not start within 60 seconds")
        try:
            port = receiver.recv()
        except EOFError as error:
            raise RuntimeError("Benchmark server failed to start; see its traceback") from error
        yield f"http://127.0.0.1:{port}"
    finally:
        receiver.close()
        if process.is_alive():
            process.terminate()
        process.join(timeout=5)
        if process.is_alive():
            process.kill()
            process.join()
        process.close()


def plot(path, rows, reuse_keys):
    import numpy as np
    from matplotlib.figure import Figure

    figure = Figure(figsize=(12, 9), layout="constrained")
    axes = figure.subplots(2, 1)
    sizes = sorted({row["ad_count"] for row in rows})
    schemes = list(dict.fromkeys(row["scheme"] for row in rows))
    for scheme in schemes:
        for axis, metric, title in zip(
            axes,
            ("total_seconds", "request_seconds"),
            ("Total client time", "HTTP round trip (includes server scoring)"),
        ):
            averages = [mean(
                row[metric] for row in rows
                if row["scheme"] == scheme and row["ad_count"] == size
            ) for size in sizes]
            measured, = axis.plot(sizes, averages, marker="o", label=f"{scheme} mean")
            if len(sizes) >= 2:
                # Fit the plotted means, giving each ad count equal weight.
                slope, intercept = np.polyfit(sizes, averages, 1)
                fitted = slope * np.asarray(sizes) + intercept
                residual = np.sum((np.asarray(averages) - fitted) ** 2)
                total = np.sum((np.asarray(averages) - np.mean(averages)) ** 2)
                r_squared = f"{1 - residual / total:.3f}" if total > 0 else "N/A"
                axis.plot(
                    sizes, fitted, linestyle="--", color=measured.get_color(),
                    label=(
                        f"{scheme} fit: y = {slope:.3e}x {intercept:+.3e} "
                        f"(R² = {r_squared})"
                    ),
                )
            axis.set_title(title)
            axis.set_xlabel("Number of ads")
            axis.set_ylabel("Mean seconds")
            axis.set_ylim(bottom=0)
            axis.grid(alpha=0.3)
            axis.legend(fontsize=8)
    mode = "reused keys; initial setup excluded" if reuse_keys else "fresh keys each request; setup included"
    figure.suptitle(f"{' vs '.join(schemes)}\n{mode}")
    output = path.with_suffix(".png")
    output.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(output, dpi=150)
    print(f"Saved plot to {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--schemes", nargs="+", choices=list(BACKENDS), default=list(BACKENDS),
        help="Backends to compare (default: all supported backends)",
    )
    parser.add_argument(
        "--sizes", type=int, nargs="+",
        default=[10, 50, 100, 250, 500, 750, 1000, 2500, 5000, 7500, 10000],
    )
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--timeout", type=float, default=120)
    parser.add_argument("--reuse_keys", action="store_true")
    parser.add_argument("--output", type=Path, default=Path("results/ad_size_timing"))
    args = parser.parse_args()
    schemes = list(dict.fromkeys(args.schemes))
    if any(size < 1 or size > 10000 for size in args.sizes):
        parser.error("--sizes must be between 1 and 10000")
    if args.runs < 1 or args.warmup < 0 or args.timeout <= 0:
        parser.error("--runs and --timeout must be positive; --warmup must be nonnegative")

    # Replay the same profiles for all selected schemes and every size.
    source = new_random_source(args.seed)
    warmups = [random_interests(source) for _ in range(args.warmup)]
    profiles = [random_interests(source) for _ in range(args.runs)]
    rows = []
    with TemporaryDirectory(prefix="ad-size-benchmark-") as folder:
        ads_path = Path(folder) / "ads.py"
        for size in sorted(set(args.sizes)):
            generate_ads(size, ads_path, seed=args.seed)
            with benchmark_server(ads_path, schemes) as url:
                for scheme in schemes:
                    factory = BACKENDS[scheme]
                    print(f"{size} ads: {scheme}", flush=True)
                    client = None
                    setup = 0.0
                    if args.reuse_keys:
                        start = perf_counter()
                        client = factory()
                        setup = perf_counter() - start
                    for interests in warmups:
                        runClient(url, interests, args.timeout, scheme, client=client, client_factory=factory)
                    for run, interests in enumerate(profiles, 1):
                        result = runClient(url, interests, args.timeout, scheme, client=client, client_factory=factory)
                        rows.append({
                            "ad_count": size, "run": run, "seed": args.seed,
                            "key_mode": "reused" if args.reuse_keys else "fresh",
                            "initial_setup_seconds": setup, **result,
                        })
                        print(f"  run {run}/{args.runs}: {result['total_seconds']:.4f} s", flush=True)
                    save(args.output.with_suffix(".csv"), rows)
    plot(args.output, rows, args.reuse_keys)


if __name__ == "__main__":
    main()
