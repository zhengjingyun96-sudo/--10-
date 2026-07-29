import csv
import glob
import statistics
from collections import defaultdict

files = sorted(
    glob.glob(
        "results/stage7_xts_benchmark_run*.csv"
    )
)

if len(files) != 5:
    raise SystemExit(
        f"Expected 5 CSV files, found {len(files)}"
    )

implementations = {
    "encrypt": [
        "XTS-REF-ENC",
        "XTS-AESNI-ENC",
    ],
    "decrypt": [
        "XTS-REF-DEC",
        "XTS-AESNI-DEC",
    ],
}

records = defaultdict(
    lambda: {
        "throughput": [],
        "ns_per_call": [],
        "ns_per_byte": [],
        "speedup": [],
    }
)

for filename in files:
    with open(filename, newline="") as file:
        reader = csv.DictReader(file)

        for row in reader:
            key = (
                row["operation"],
                int(row["message_bytes"]),
                row["implementation"],
            )

            records[key]["throughput"].append(
                float(row["mib_per_second"])
            )

            records[key]["ns_per_call"].append(
                float(row["ns_per_call"])
            )

            records[key]["ns_per_byte"].append(
                float(row["ns_per_byte"])
            )

            records[key]["speedup"].append(
                float(row["speedup_vs_reference"])
            )

message_sizes = sorted(
    {
        message_size
        for _, message_size, _ in records
    }
)

print("=" * 100)
print("AES-128-XTS aggregate benchmark")
print("=" * 100)
print(f"Benchmark files: {len(files)}")

for operation in ("encrypt", "decrypt"):
    print()
    print("#" * 100)
    print(f"Operation: {operation.upper()}")
    print("#" * 100)

    for message_size in message_sizes:
        print()
        print("-" * 100)
        print(f"Message size: {message_size} bytes")
        print("-" * 100)

        print(
            f"{'Implementation':<19}"
            f"{'Median MiB/s':>19}"
            f"{'Median ns/call':>20}"
            f"{'Median ns/byte':>20}"
            f"{'Median speedup':>20}"
        )

        for name in implementations[operation]:
            values = records[
                (
                    operation,
                    message_size,
                    name,
                )
            ]

            throughput = statistics.median(
                values["throughput"]
            )

            ns_per_call = statistics.median(
                values["ns_per_call"]
            )

            ns_per_byte = statistics.median(
                values["ns_per_byte"]
            )

            speedup = statistics.median(
                values["speedup"]
            )

            print(
                f"{name:<19}"
                f"{throughput:>19.3f}"
                f"{ns_per_call:>20.3f}"
                f"{ns_per_byte:>20.6f}"
                f"{speedup:>19.3f}x"
            )
