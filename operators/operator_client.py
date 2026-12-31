#!/usr/bin/env python3
"""Send an aggregate operator heartbeat or threat summary without raw telemetry."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener


DEFAULT_CONFIG = Path(__file__).resolve().parent / "operator_a" / "config.json"
OPERATOR_IDS = {"operator_a", "operator_b", "operator_c", "operator_d"}
THREAT_TYPES = {"ddos", "sms_phishing", "botnet", "signal_spoofing"}
SEVERITIES = {"low", "medium", "high", "critical"}


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def load_config(path: Path) -> dict[str, Any]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"Cannot read operator config {path}: {error}") from error
    required = ("operator_id", "name", "region", "data_partition_id", "backend_url", "api_key_env")
    if not isinstance(config, dict) or any(not isinstance(config.get(key), str) or not config[key] for key in required):
        raise ValueError("Operator config must define operator_id, name, region, data_partition_id, backend_url, and api_key_env.")
    if config["operator_id"] not in OPERATOR_IDS:
        raise ValueError("Operator config operator_id must be operator_a, operator_b, operator_c, or operator_d.")
    if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", config["api_key_env"]):
        raise ValueError("api_key_env must be an environment-variable name.")
    return config


def report_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password:
        raise ValueError("Backend URL must be an http(s) URL without embedded credentials.")
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1", "backend"}:
        raise ValueError("Backend URL must use HTTPS outside the local Compose network.")
    base = base_url.rstrip("/")
    return f"{base}/operator/report" if base.endswith("/api") else f"{base}/api/operator/report"


def build_payload(config: dict[str, Any], event_count: int, threat_type: str | None, severity: str) -> dict[str, Any]:
    is_threat_report = event_count > 0
    return {
        "report_type": "threat_summary" if is_threat_report else "operator_heartbeat",
        "operator_id": config["operator_id"],
        "operator_name": config["name"],
        "region": config["region"],
        "data_partition_id": config["data_partition_id"],
        "status": "online",
        "observed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "summary": {
            "event_count": event_count,
            "threat_type": threat_type if is_threat_report else None,
            "severity": severity if is_threat_report else None,
        },
        "raw_data_included": False,
    }


def post_report(config: dict[str, Any], payload: dict[str, Any]) -> dict[str, Any]:
    api_key = os.getenv(config["api_key_env"])
    if not api_key:
        raise ValueError(f"Required scoped API key is missing: {config['api_key_env']}")
    backend = os.getenv("BACKEND_URL", config["backend_url"])
    request = Request(
        report_url(backend),
        data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-operator-key": api_key},
        method="POST",
    )
    try:
        opener = build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=10) as response:
            result = json.loads(response.read().decode("utf-8"))
            if not isinstance(result, dict):
                raise ValueError("Backend returned an unexpected report response.")
            return result
    except HTTPError as error:
        raise RuntimeError(f"Backend rejected the operator report (HTTP {error.code}).") from None
    except URLError as error:
        raise RuntimeError(f"Could not reach the backend: {error.reason}.") from None
    except TimeoutError:
        raise RuntimeError("Backend did not respond before the request timed out.") from None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="path to this operator's config JSON")
    parser.add_argument("--event-count", type=int, default=0, help="local aggregate event count; raw records are never sent")
    parser.add_argument("--threat-type", choices=sorted(THREAT_TYPES), help="sanitized threat category for an aggregate report")
    parser.add_argument("--severity", choices=sorted(SEVERITIES), default="medium")
    args = parser.parse_args()
    if args.event_count < 0:
        parser.error("--event-count cannot be negative.")
    if args.event_count > 0 and not args.threat_type:
        parser.error("--threat-type is required when --event-count is greater than zero.")
    return args


def main() -> int:
    try:
        args = parse_args()
        config = load_config(args.config)
        payload = build_payload(config, args.event_count, args.threat_type, args.severity)
        result = post_report(config, payload)
    except (ValueError, RuntimeError) as error:
        print(f"Operator report failed: {error}", file=sys.stderr)
        return 1
    report = result.get("report", {})
    print(json.dumps({
        "status": "accepted",
        "operator": config["operator_id"],
        "report_id": report.get("report_id"),
        "raw_data_included": False,
    }, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
