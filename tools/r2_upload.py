#!/usr/bin/env python3
"""Upload Dalamud release assets to Cloudflare R2 and purge edge cache."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config

MANIFEST_CACHE_CONTROL = "public, max-age=60, must-revalidate"
IMMUTABLE_CACHE_CONTROL = "public, max-age=31536000, immutable"
TAG_PREFIX_RE = re.compile(r"^(\d{2}-\d{2}-\d{2}-\d{2})/")
KEEP_VERSIONS = 5


def require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def create_s3_client(account_id: str, access_key: str, secret_key: str) -> Any:
    return boto3.client(
        "s3",
        endpoint_url=f"https://{account_id}.r2.cloudflarestorage.com",
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name="auto",
        config=Config(retries={"max_attempts": 3, "mode": "standard"}),
    )


def list_keys(s3: Any, bucket: str) -> list[str]:
    keys: list[str] = []
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            keys.append(obj["Key"])
    return keys


def purge_cache(zone_id: str, token: str, urls: list[str]) -> None:
    payload = json.dumps({"files": urls}).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/zones/{zone_id}/purge_cache",
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        result = json.loads(resp.read().decode("utf-8"))
    if not result.get("success"):
        raise RuntimeError(f"Cloudflare purge_cache failed: {result}")
    for url in urls:
        print(f"[purged] {url}")


def cleanup_old_versions(s3: Any, bucket: str) -> None:
    keys = list_keys(s3, bucket)
    tags = sorted({m.group(1) for k in keys if (m := TAG_PREFIX_RE.match(k))})
    keep = set(tags[-KEEP_VERSIONS:])

    stale_keys = [
        k for k in keys if (m := TAG_PREFIX_RE.match(k)) and m.group(1) not in keep
    ]
    for i in range(0, len(stale_keys), 1000):
        batch = [{"Key": k} for k in stale_keys[i : i + 1000]]
        s3.delete_objects(Bucket=bucket, Delete={"Objects": batch})
    for k in stale_keys:
        print(f"[deleted] {k}")

    print(f"[cleanup] kept versions: {sorted(keep)}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Upload Dalamud release to R2")
    parser.add_argument("--tag", required=True, help="Release tag (e.g. 26-12-08-01)")
    parser.add_argument("--assets-dir", default="./assets", help="Directory containing hashes.json and latest.7z")
    args = parser.parse_args()

    tag = args.tag.strip()
    assets_dir = Path(args.assets_dir)
    hashes_path = assets_dir / "hashes.json"
    archive_path = assets_dir / "latest.7z"
    if not hashes_path.is_file():
        raise FileNotFoundError(f"Missing {hashes_path}")
    if not archive_path.is_file():
        raise FileNotFoundError(f"Missing {archive_path}")

    account_id = require_env("R2_ACCOUNT_ID")
    access_key = require_env("R2_ACCESS_KEY_ID")
    secret_key = require_env("R2_SECRET_ACCESS_KEY")
    zone_id = require_env("CF_ZONE_ID")
    purge_token = require_env("CF_PURGE_API_TOKEN")
    bucket = os.environ.get("R2_BUCKET_NAME", "dalamud-distribute").strip()
    cdn_base_url = os.environ.get("CDN_BASE_URL", "https://dalamud-dis.atmoomen.top").strip().rstrip("/")

    s3 = create_s3_client(account_id, access_key, secret_key)

    s3.put_object(
        Bucket=bucket,
        Key=f"{tag}/hashes.json",
        Body=hashes_path.read_bytes(),
        ContentType="application/json; charset=utf-8",
        CacheControl=IMMUTABLE_CACHE_CONTROL,
    )
    print(f"[uploaded] {tag}/hashes.json")

    with archive_path.open("rb") as f:
        s3.upload_fileobj(
            f,
            bucket,
            f"{tag}/latest.7z",
            ExtraArgs={
                "ContentType": "application/x-7z-compressed",
                "CacheControl": IMMUTABLE_CACHE_CONTROL,
            },
        )
    print(f"[uploaded] {tag}/latest.7z")

    s3.put_object(
        Bucket=bucket,
        Key="RELEASE",
        Body=tag.encode("utf-8"),
        ContentType="text/plain; charset=utf-8",
        CacheControl=MANIFEST_CACHE_CONTROL,
    )
    print(f"[uploaded] RELEASE ({tag})")

    purge_cache(zone_id, purge_token, [f"{cdn_base_url}/RELEASE"])
    cleanup_old_versions(s3, bucket)
    return 0


if __name__ == "__main__":
    sys.exit(main())
