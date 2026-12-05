#!/usr/bin/env python3
"""Evaluate retrieval quality, index-build cost, query latency, and sanitizer coverage."""
import json
import os
import sys
import time

import numpy as np
from scipy import stats

REPOSITORY_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BACKEND_DIR = os.path.join(REPOSITORY_ROOT, "backend")
sys.path.insert(0, REPOSITORY_ROOT)
sys.path.insert(0, BACKEND_DIR)
from app.retriever import HybridKnowledgeEngine
from app.sanitizer import LogSanitizer

DATA_DIR = os.path.join(BACKEND_DIR, "data")
BENCHMARKS = (
    ("Development", os.path.join(DATA_DIR, "eval_benchmark.json")),
    ("Held-out", os.path.join(DATA_DIR, "eval_benchmark_holdout.json")),
)

SANITIZER_SAMPLES = (
    {"raw": "ERROR peer=192.0.2.10 password=SamplePass-19", "forbidden": ["192.0.2.10", "SamplePass-19"]},
    {"raw": "ERROR token=synthetic-token-123", "forbidden": ["synthetic-token-123"]},
    {"raw": "ERROR Authorization: Bearer abc.def.synthetic", "forbidden": ["abc.def.synthetic"]},
    {"raw": "ERROR AWS key AKIAIOSFODNN7EXAMPLE rejected", "forbidden": ["AKIAIOSFODNN7EXAMPLE"]},
    {"raw": "ERROR URL https://user:syntheticpass@example.invalid/db", "forbidden": ["syntheticpass"]},
    {"raw": "ERROR secret='example-secret-value'", "forbidden": ["example-secret-value"]},
    {"raw": "ERROR api_key=fake-api-key-value", "forbidden": ["fake-api-key-value"]},
    {"raw": "ERROR passwd:sample-pass-77", "forbidden": ["sample-pass-77"]},
    {
        "raw": "ERROR key -----BEGIN RSA PRIVATE KEY-----\nsynthetic-private-key-material\n-----END RSA PRIVATE KEY-----",
        "forbidden": ["synthetic-private-key-material"],
    },
    {"raw": "ERROR peer 203.0.113.8 disconnected", "forbidden": ["203.0.113.8"]},
    {"raw": "ERROR bind 0.0.0.0:80; upstream 127.0.0.1:8000", "preserve": ["0.0.0.0", "127.0.0.1"]},
    {
        "raw": 'ERROR {"password": "synthetic value with spaces", "service": "api"}',
        "forbidden": ["synthetic value with spaces"],
        "preserve": ['"service": "api"'],
    },
    {
        "raw": "ERROR x-api-key=synthetic-key endpoint=/health",
        "forbidden": ["synthetic-key"],
        "preserve": ["endpoint=/health"],
    },
    {
        "raw": "ERROR Authorization: Basic YWJjL2RlZg== endpoint=/health",
        "forbidden": ["YWJjL2RlZg=="],
        "preserve": ["endpoint=/health"],
    },
    {
        "raw": "ERROR Authorization: Bearer abc+/def== endpoint=/health",
        "forbidden": ["abc+/def=="],
        "preserve": ["endpoint=/health"],
    },
    {
        "raw": "ERROR request?token=synthetic-query-token&mode=read",
        "forbidden": ["synthetic-query-token"],
        "preserve": ["mode=read"],
    },
)


def reciprocal_rank(retrieved_sources, expected_sources):
    expected = set(expected_sources) if isinstance(expected_sources, list) else {expected_sources}
    for rank, source in enumerate(retrieved_sources, start=1):
        if source in expected:
            return 1.0 / rank
    return 0.0


def evaluate_dataset(engine, dataset):
    if not dataset:
        raise ValueError("Benchmark dataset must contain at least one query.")

    vector_rr, bm25_rr, hybrid_rr, latencies_ms = [], [], [], []
    for item in dataset:
        query = item["query"]
        expected = item.get("expected_sources", item["expected_source"])
        vector_sources = [row["meta"]["source"] for row in engine.search_vector_only(query, top_k=3)]
        bm25_sources = [row["meta"]["source"] for row in engine.search_bm25_only(query, top_k=3)]
        started = time.perf_counter()
        hybrid_sources = [
            row["meta"]["source"]
            for row in engine.search_hybrid(query, stack_filter=item["stack"], top_k=3)
        ]
        latencies_ms.append((time.perf_counter() - started) * 1000.0)
        vector_rr.append(reciprocal_rank(vector_sources, expected))
        bm25_rr.append(reciprocal_rank(bm25_sources, expected))
        hybrid_rr.append(reciprocal_rank(hybrid_sources, expected))
    return {
        "count": len(dataset),
        "vector_rr": vector_rr,
        "bm25_rr": bm25_rr,
        "hybrid_rr": hybrid_rr,
        "latencies_ms": latencies_ms,
    }


def ranking_metrics(reciprocal_ranks):
    values = np.asarray(reciprocal_ranks, dtype=float)
    if values.size == 0:
        raise ValueError("Cannot report retrieval metrics for an empty result set.")
    return {
        "hit_at_3": float(np.mean(values > 0) * 100.0),
        "mrr": float(np.mean(values)),
    }


def compare_hybrid_rankings(development):
    hybrid = np.asarray(development["hybrid_rr"], dtype=float)
    baselines = (
        ("TF-IDF", np.asarray(development["vector_rr"], dtype=float)),
        ("BM25", np.asarray(development["bm25_rr"], dtype=float)),
    )
    comparisons = []

    for name, baseline in baselines:
        if hybrid.shape != baseline.shape or hybrid.size == 0:
            raise ValueError("Hybrid and baseline rankings must be non-empty and aligned.")
        if np.all(hybrid == baseline):
            statistic, p_value = 0.0, 1.0
        else:
            result = stats.wilcoxon(
                hybrid,
                baseline,
                alternative="greater",
                method="auto",
            )
            statistic, p_value = float(result.statistic), float(result.pvalue)
        comparisons.append({
            "baseline": name,
            "statistic": statistic,
            "p_value": p_value,
        })

    ordered = sorted(
        range(len(comparisons)),
        key=lambda index: comparisons[index]["p_value"],
    )
    adjusted_p_value = 0.0
    for rank, index in enumerate(ordered):
        adjusted_p_value = max(
            adjusted_p_value,
            (len(comparisons) - rank) * comparisons[index]["p_value"],
        )
        comparisons[index]["holm_p_value"] = min(1.0, adjusted_p_value)
        comparisons[index]["supports_improvement"] = adjusted_p_value < 0.05

    return comparisons


def sanitizer_coverage():
    passed = 0
    for sample in SANITIZER_SAMPLES:
        sanitized, _, _ = LogSanitizer.filter_and_sanitize(sample["raw"])
        secrets_removed = all(value not in sanitized for value in sample.get("forbidden", []))
        local_addresses_preserved = all(value in sanitized for value in sample.get("preserve", []))
        passed += int(secrets_removed and local_addresses_preserved)
    return passed, len(SANITIZER_SAMPLES)


def report_dataset(name, result):
    latencies = result["latencies_ms"]
    print(f"{name:12} N={result['count']:2}")
    for method, key in (("TF-IDF", "vector_rr"), ("BM25", "bm25_rr"), ("Hybrid", "hybrid_rr")):
        metrics = ranking_metrics(result[key])
        print(
            f"  {method:7} Hit@3={metrics['hit_at_3']:6.2f}% | "
            f"MRR={metrics['mrr']:.4f}"
        )
    print(
        f"  Hybrid query latency | mean={np.mean(latencies):.2f} ms | "
        f"p95={np.percentile(latencies, 95):.2f} ms"
    )


def main():
    build_started = time.perf_counter()
    engine = HybridKnowledgeEngine()
    build_seconds = time.perf_counter() - build_started
    datasets = []
    for name, path in BENCHMARKS:
        with open(path, "r", encoding="utf-8") as benchmark_file:
            dataset = json.load(benchmark_file)
        datasets.append((name, evaluate_dataset(engine, dataset)))

    development = datasets[0][1]
    comparisons = compare_hybrid_rankings(development)
    sanitizer_passed, sanitizer_total = sanitizer_coverage()
    print("=" * 84)
    print("SENTINELOPS RETRIEVAL AND SAFETY EVALUATION")
    print("=" * 84)
    print(f"Indexed chunks             : {len(engine.documents)}")
    print(f"Index build time           : {build_seconds:.2f} seconds")
    for name, result in datasets:
        report_dataset(name, result)
    print("Development paired Wilcoxon tests (one-sided; Holm-adjusted):")
    for comparison in comparisons:
        conclusion = "yes" if comparison["supports_improvement"] else "no"
        print(
            f"  Hybrid vs {comparison['baseline']:6} | "
            f"W={comparison['statistic']:.4f} | "
            f"p={comparison['p_value']:.4f} | "
            f"Holm p={comparison['holm_p_value']:.4f} | "
            f"improvement at alpha=0.05: {conclusion}"
        )
    print(
        f"Sanitizer cases passed     : {sanitizer_passed}/{sanitizer_total} "
        "(synthetic secret removal and local-address preservation)"
    )
    print("=" * 84)


if __name__ == "__main__":
    main()
