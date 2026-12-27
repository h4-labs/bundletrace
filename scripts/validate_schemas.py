#!/usr/bin/env python3
"""Validate bundletrace exports against official upstream JSON Schemas.

Validates:
- CycloneDX 1.7 (bom-1.7.schema.json + jsf-0.82 + spdx subschemas) + unique bom-ref check
- SPDX 2.3 (spdx-2.3.schema.json) + unique SPDXID check
- SARIF 2.1.0 (sarif-schema-2.1.0.json)
- OpenAPI 3.1.0 (oas/3.1/schema/2022-10-07)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

SCHEMAS = {
    "bom-1.7.schema.json": "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/bom-1.7.schema.json",
    "jsf-0.82.schema.json": "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/jsf-0.82.schema.json",
    "spdx.schema.json": "https://raw.githubusercontent.com/CycloneDX/specification/1.7/schema/spdx.schema.json",
    "spdx-2.3.schema.json": "https://raw.githubusercontent.com/spdx/spdx-spec/v2.3.1/schemas/spdx-schema.json",
    "sarif-2.1.0.json": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    "openapi-3.1.schema.json": "https://spec.openapis.org/oas/3.1/schema/2022-10-07",
}


def ensure_schemas(schema_dir: str, fetch: bool) -> None:
    os.makedirs(schema_dir, exist_ok=True)
    for name, url in SCHEMAS.items():
        path = os.path.join(schema_dir, name)
        if os.path.exists(path) and os.path.getsize(path) > 0:
            continue
        if not fetch:
            raise FileNotFoundError(f"Missing schema {path} (rerun with --fetch)")
        last_err: Exception | None = None
        for attempt in range(4):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "bundletrace-schema-check/1.0"})
                with urllib.request.urlopen(req, timeout=30) as resp:
                    data = resp.read()
                with open(path, "wb") as fh:
                    fh.write(data)
                print(f"fetched {name} ({len(data)} bytes)")
                last_err = None
                break
            except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError) as err:
                last_err = err
                if attempt < 3:
                    time.sleep(2 ** attempt)
        if last_err is not None:
            raise last_err


def make_cdx_validator(schema_dir: str):
    from jsonschema import Draft7Validator

    bom = json.load(open(os.path.join(schema_dir, "bom-1.7.schema.json"), encoding="utf-8"))
    jsf = json.load(open(os.path.join(schema_dir, "jsf-0.82.schema.json"), encoding="utf-8"))
    spdx = json.load(open(os.path.join(schema_dir, "spdx.schema.json"), encoding="utf-8"))
    try:
        from referencing import Registry, Resource

        registry = Registry().with_resources(
            [
                ("http://cyclonedx.org/schema/jsf-0.82.schema.json", Resource.from_contents(jsf)),
                ("jsf-0.82.schema.json", Resource.from_contents(jsf)),
                ("http://cyclonedx.org/schema/spdx.schema.json", Resource.from_contents(spdx)),
                ("spdx.schema.json", Resource.from_contents(spdx)),
            ]
        )
        return Draft7Validator(bom, registry=registry)
    except ImportError:
        from jsonschema import RefResolver

        store = {
            "http://cyclonedx.org/schema/jsf-0.82.schema.json": jsf,
            "jsf-0.82.schema.json": jsf,
            "http://cyclonedx.org/schema/spdx.schema.json": spdx,
            "spdx.schema.json": spdx,
        }
        return Draft7Validator(bom, resolver=RefResolver.from_schema(bom, store=store))


def collect_dups(values: list[str]) -> list[str]:
    seen: set[str] = set()
    dups: list[str] = []
    for v in values:
        if v in seen:
            dups.append(v)
        seen.add(v)
    return dups


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--schema-dir", required=True)
    ap.add_argument("--fetch", action="store_true")
    ap.add_argument("--cyclonedx", action="append", default=[])
    ap.add_argument("--spdx", action="append", default=[])
    ap.add_argument("--sarif", action="append", default=[])
    ap.add_argument("--openapi", action="append", default=[])
    ap.add_argument("--openvex", action="append", default=[])
    args = ap.parse_args()

    from jsonschema import Draft202012Validator, Draft7Validator

    ensure_schemas(args.schema_dir, args.fetch)
    failures = 0

    if args.cyclonedx:
        cdx_v = make_cdx_validator(args.schema_dir)
        for path in args.cyclonedx:
            doc = json.load(open(path, encoding="utf-8"))
            errs = list(cdx_v.iter_errors(doc))
            refs = [
                item["bom-ref"]
                for section in ("components", "services")
                for item in doc.get(section, [])
                if "bom-ref" in item
            ]
            dups = collect_dups(refs)
            status = "PASS" if not errs and not dups else "FAIL"
            print(f"[CycloneDX 1.7] {status} {path} (errors={len(errs)}, dup_bom_refs={len(dups)})")
            for e in errs[:5]:
                print(f"  - {list(e.path)}: {e.message}")
            if dups:
                print(f"  - duplicate bom-refs: {dups[:5]}")
            if errs or dups:
                failures += 1

    if args.spdx:
        spdx_schema = json.load(open(os.path.join(schema_dir := args.schema_dir, "spdx-2.3.schema.json"), encoding="utf-8"))
        spdx_v = Draft7Validator(spdx_schema)
        for path in args.spdx:
            doc = json.load(open(path, encoding="utf-8"))
            errs = list(spdx_v.iter_errors(doc))
            ids = [p["SPDXID"] for p in doc.get("packages", []) if "SPDXID" in p]
            if "SPDXID" in doc:
                ids.append(doc["SPDXID"])
            dups = collect_dups(ids)
            status = "PASS" if not errs and not dups else "FAIL"
            print(f"[SPDX 2.3]      {status} {path} (errors={len(errs)}, dup_spdxids={len(dups)})")
            for e in errs[:5]:
                print(f"  - {list(e.path)}: {e.message}")
            if dups:
                print(f"  - duplicate SPDXIDs: {dups[:5]}")
            if errs or dups:
                failures += 1

    if args.sarif:
        sarif_schema = json.load(open(os.path.join(args.schema_dir, "sarif-2.1.0.json"), encoding="utf-8"))
        sarif_v = Draft7Validator(sarif_schema)
        for path in args.sarif:
            doc = json.load(open(path, encoding="utf-8"))
            errs = list(sarif_v.iter_errors(doc))
            status = "PASS" if not errs else "FAIL"
            print(f"[SARIF 2.1.0]   {status} {path} (errors={len(errs)})")
            for e in errs[:5]:
                print(f"  - {list(e.path)}: {e.message}")
            if errs:
                failures += 1

    if args.openapi:
        oas_schema = json.load(open(os.path.join(args.schema_dir, "openapi-3.1.schema.json"), encoding="utf-8"))
        oas_v = Draft202012Validator(oas_schema)
        for path in args.openapi:
            doc = json.load(open(path, encoding="utf-8"))
            errs = list(oas_v.iter_errors(doc))
            status = "PASS" if not errs else "FAIL"
            print(f"[OpenAPI 3.1.0] {status} {path} (errors={len(errs)})")
            for e in errs[:5]:
                print(f"  - {list(e.path)}: {e.message}")
            if errs:
                failures += 1

    if args.openvex:
        valid_status = {"not_affected", "affected", "fixed", "under_investigation"}
        valid_just = {
            "component_not_present",
            "vulnerable_code_not_present",
            "vulnerable_code_not_in_execute_path",
            "vulnerable_code_cannot_be_controlled_by_adversary",
            "inline_mitigations_already_exist",
        }
        for path in args.openvex:
            doc = json.load(open(path, encoding="utf-8"))
            errs = []
            if doc.get("@context") != "https://openvex.dev/ns/v0.2.0":
                errs.append("missing/invalid @context")
            for k in ("@id", "author", "timestamp", "version", "statements"):
                if k not in doc:
                    errs.append(f"missing required field '{k}'")
            for i, s in enumerate(doc.get("statements", [])):
                st = s.get("status")
                if st not in valid_status:
                    errs.append(f"statements[{i}]: invalid status {st!r}")
                if not s.get("vulnerability", {}).get("name"):
                    errs.append(f"statements[{i}]: missing vulnerability.name")
                if not s.get("products"):
                    errs.append(f"statements[{i}]: missing products")
                if st == "not_affected" and s.get("justification") not in valid_just and not s.get("impact_statement"):
                    errs.append(f"statements[{i}]: not_affected requires valid justification or impact_statement")
            status = "PASS" if not errs else "FAIL"
            print(f"[OpenVEX 0.2.0] {status} {path} (errors={len(errs)}, statements={len(doc.get('statements', []))})")
            for e in errs[:5]:
                print(f"  - {e}")
            if errs:
                failures += 1

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
