#!/usr/bin/env python3
"""Run the local Flower simulation and optionally publish aggregate round summaries."""

from __future__ import annotations

import argparse
import importlib.util
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener


LOGGER = logging.getLogger("federated-coordinator")
OPERATOR_IDS = {"operator_a", "operator_b", "operator_c", "operator_d"}


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _processed_dir() -> Path:
    configured = Path(os.getenv("PROCESSED_DATA_DIR", "data/processed"))
    return configured if configured.is_absolute() else _repo_root() / configured


def _load_simulation() -> Any:
    simulation_path = _repo_root() / "ml" / "federated" / "simulation.py"
    if not simulation_path.is_file():
        raise FileNotFoundError(f"Federated simulation module not found: {simulation_path}")
    spec = importlib.util.spec_from_file_location("telecom_federated_simulation", simulation_path)
    if spec is None or spec.loader is None:
        raise ImportError("Unable to load the federated simulation module.")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _backend_report_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("BACKEND_URL must be an http(s) URL without embedded credentials.")
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1", "backend"}:
        raise ValueError("BACKEND_URL must use HTTPS outside the local Compose network.")
    base = base_url.rstrip("/")
    return f"{base}/operator/report" if base.endswith("/api") else f"{base}/api/operator/report"


def _operator_key(operator_id: str) -> str | None:
    raw_keys = os.getenv("OPERATOR_API_KEYS")
    if not raw_keys:
        return None
    try:
        keys = json.loads(raw_keys)
    except json.JSONDecodeError as error:
        raise ValueError("OPERATOR_API_KEYS must contain a JSON object.") from error
    if not isinstance(keys, dict):
        raise ValueError("OPERATOR_API_KEYS must contain a JSON object.")
    value = keys.get(operator_id)
    return value if isinstance(value, str) and value else None


def _post_summary(summary: dict[str, Any], backend_url: str, operator_id: str) -> bool:
    key = _operator_key(operator_id)
    if key is None:
        LOGGER.warning("Not posting round summary: no scoped key configured for %s.", operator_id)
        return False
    url = _backend_report_url(backend_url)
    request = Request(
        url,
        data=json.dumps(summary, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-operator-key": key},
        method="POST",
    )
    try:
        opener = build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=8) as response:
            if response.status < 200 or response.status >= 300:
                LOGGER.warning("Backend declined round summary with HTTP %s.", response.status)
                return False
        return True
    except HTTPError as error:
        LOGGER.warning("Backend declined round summary with HTTP %s.", error.code)
    except URLError as error:
        LOGGER.warning("Unable to post round summary: %s.", error.reason)
    except TimeoutError:
        LOGGER.warning("Backend timed out while receiving round summary.")
    return False


def _summarize_round(
    partition_mode: str,
    round_result: dict[str, Any],
    client_sizes: dict[str, int],
) -> dict[str, Any]:
    metrics = round_result.get("validation_metrics", {})
    active_operators = sorted(
        name for name, count in round_result.get("client_sample_counts", client_sizes).items()
        if isinstance(count, int) and count > 0
    )
    return {
        "report_type": "federated_round_summary",
        "partition_mode": partition_mode,
        "round": round_result.get("round"),
        "accuracy": round(metrics.get("accuracy", 0.0), 6),
        "macro_f1": round(metrics.get("macro_f1", 0.0), 6),
        "weighted_f1": round(metrics.get("weighted_f1", 0.0), 6),
        "active_operators": active_operators,
        "raw_data_included": False,
    }


def run_coordinator(args: argparse.Namespace) -> int:
    simulation = _load_simulation()
    processed_dir = _processed_dir()
    backend_url = os.getenv("BACKEND_URL", "").strip()
    operator_id = os.getenv("COORDINATOR_OPERATOR", "operator_a").strip()
    if backend_url and operator_id not in OPERATOR_IDS:
        raise ValueError("COORDINATOR_OPERATOR must be operator_a, operator_b, operator_c, or operator_d.")

    modes = ["iid", "non_iid"] if args.partition_mode == "both" else [args.partition_mode]
    for mode in modes:
        config = simulation.FederatedConfig(
            processed_dir=processed_dir,
            partition_mode=mode,
            rounds=args.rounds,
            random_state=args.random_seed,
        )
        report = simulation.run_federated(config)
        client_sizes = report.get("client_sizes", {})
        for round_result in report.get("rounds", []):
            summary = _summarize_round(mode, round_result, client_sizes)
            LOGGER.info(json.dumps(summary, separators=(",", ":"), sort_keys=True))
            if backend_url:
                _post_summary(summary, backend_url, operator_id)
        final_metrics = report.get("final_metrics", {})
        LOGGER.info(json.dumps({
            "event": "federated_run_complete",
            "partition_mode": mode,
            "rounds": args.rounds,
            "accuracy": round(final_metrics.get("accuracy", 0.0), 6),
            "macro_f1": round(final_metrics.get("macro_f1", 0.0), 6),
            "weighted_f1": round(final_metrics.get("weighted_f1", 0.0), 6),
            "active_operators": sorted(name for name, count in client_sizes.items() if count > 0),
            "raw_data_included": False,
        }, separators=(",", ":"), sort_keys=True))
    return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--partition-mode",
        choices=("iid", "non_iid", "both"),
        default=os.getenv("FL_PARTITION_MODE", "both"),
        help="partition to aggregate; defaults to both IID and non-IID runs",
    )
    parser.add_argument("--rounds", type=int, default=int(os.getenv("FL_ROUNDS", "5")))
    parser.add_argument("--random-seed", type=int, default=int(os.getenv("RANDOM_SEED", "42")))
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be at least one.")
    return args


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    try:
        return run_coordinator(parse_args())
    except (FileNotFoundError, ImportError, ValueError, RuntimeError) as error:
        LOGGER.error("Federated coordinator stopped: %s", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
