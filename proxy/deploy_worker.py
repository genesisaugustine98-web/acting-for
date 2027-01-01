#!/usr/bin/env python3
"""Deploy the Acting For model proxy Worker (multipart module upload).

Reads Cloudflare credentials from /home/ubuntu/.cloudflare_env and the provider key
from /home/ubuntu/.acting_for_secrets. Never accepts secrets as CLI arguments.
Usage: python3 proxy/deploy_worker.py
"""
from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path

WORKER_JS = Path(__file__).with_name("worker.mjs")
CF_ENV = Path("/home/ubuntu/.cloudflare_env")
SECRETS = Path("/home/ubuntu/.acting_for_secrets")
WORKER_NAME = "acting-for-llm-proxy"


def read_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:]
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values


def main() -> int:
    cf = read_env_file(CF_ENV)
    secrets = read_env_file(SECRETS)
    email = cf.get("CLOUDFLARE_EMAIL", "")
    key = cf.get("CLOUDFLARE_GLOBAL_KEY", "")
    account = cf.get("CLOUDFLARE_ACCOUNT_ID", "")
    groq = secrets.get("GROQ_API_KEY", "")
    missing = [
        name
        for name, val in (
            ("CLOUDFLARE_EMAIL", email),
            ("CLOUDFLARE_GLOBAL_KEY", key),
            ("CLOUDFLARE_ACCOUNT_ID", account),
            ("GROQ_API_KEY", groq),
        )
        if not val
    ]
    if missing:
        print("missing required local secret(s): " + ", ".join(missing), file=sys.stderr)
        return 2

    metadata = json.dumps(
        {
            "main_module": "worker.mjs",
            "compatibility_date": "2026-12-01",
            "bindings": [
                {"type": "secret_text", "name": "GROQ_API_KEY", "text": groq},
            ],
        }
    )
    boundary = "----acting-for" + uuid.uuid4().hex
    parts: list[bytes] = []

    def add(name: str, content: str, ctype: str, filename: str | None = None) -> None:
        disp = f'form-data; name="{name}"'
        if filename:
            disp += f'; filename="{filename}"'
        parts.append(
            f"--{boundary}\r\nContent-Disposition: {disp}\r\nContent-Type: {ctype}\r\n\r\n".encode()
            + content.encode()
            + b"\r\n"
        )

    add("metadata", metadata, "application/json")
    add("worker.mjs", WORKER_JS.read_text(encoding="utf-8"), "application/javascript+module", "worker.mjs")
    body = b"".join(parts) + f"--{boundary}--\r\n".encode()

    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/accounts/{account}/workers/scripts/{WORKER_NAME}",
        data=body,
        method="PUT",
        headers={
            "X-Auth-Email": email,
            "X-Auth-Key": key,
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            data = json.load(resp)
            print("deploy http=", resp.status, "success=", data.get("success"))
            if not data.get("success"):
                print("errors=", [e.get("message") for e in (data.get("errors") or [])][:3], file=sys.stderr)
                return 1
            return 0
    except urllib.error.HTTPError as exc:
        try:
            data = json.load(exc)
            print(
                "deploy http=", exc.code,
                "errors=", [e.get("message") for e in (data.get("errors") or [])][:3],
                file=sys.stderr,
            )
        except Exception:
            print("deploy http=", exc.code, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
