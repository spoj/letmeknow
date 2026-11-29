#!/usr/bin/env python3
"""Require the backend a release's backend.json names to report that release's version, public service key,
roles, directory, and live /sf/1/watch carrier endpoint when carriers are advertised."""
import json, os, pathlib, subprocess, sys

config, tag = sys.argv[1:]
backend = json.loads(pathlib.Path(config).read_text())
domain, directory = backend["domain"], backend["directory"]
expected = {"version": tag.removeprefix("v"), "membership": directory["key"]}
carriers = directory.get("carriers") or []


def fetch(path):
    # Retries cover a service that is still starting after its restart.
    result = subprocess.run(
        ["curl", "-fsS", "--max-time", "10", "--retry", "6", "--retry-all-errors", "--retry-delay", "5",
         f"https://{domain}{path}"],
        capture_output=True, text=True,
    )
    if result.returncode:
        sys.exit(f"backend check of {path} failed: {result.stderr.strip()}")
    return result.stdout


def probe_carrier(carrier):
    url = f"{carrier.rstrip('/')}/sf/1/watch"
    result = subprocess.run(
        ["curl", "-sS", "--max-time", "10", "--retry", "6", "--retry-connrefused", "--retry-delay", "5",
         "-X", "POST", "-H", "Content-Type: application/json", "--data", "{}",
         "-o", os.devnull, "-w", "%{http_code}", url],
        capture_output=True, text=True,
    )
    if result.returncode:
        sys.exit(f"carrier probe of {url} failed: {result.stderr.strip()}")
    code = result.stdout.strip()
    if code != "400":
        sys.exit(f"carrier probe of {url} returned HTTP {code}, expected 400")


reported = json.loads(fetch("/health"))
if {key: reported.get(key) for key in expected} != expected:
    sys.exit(f"backend reports {json.dumps(reported)}, expected {json.dumps(expected)}")
if "roles" in reported:
    roles = reported["roles"]
    if not isinstance(roles, dict) or roles.get("membership") is not True:
        sys.exit(f"backend health roles invalid: {json.dumps(reported)}")
    if f"https://{domain}" in carriers and roles.get("carrier") is not True:
        sys.exit(f"backend advertises itself as carrier but health reports carrier={roles.get('carrier')!r}")

if json.loads(fetch("/.well-known/letmeknow.json")) != directory:
    sys.exit(f"{domain} publishes another directory than {config} names")

for carrier in carriers:
    probe_carrier(carrier)

evidence = {**expected, "domain": domain}
if carriers:
    evidence["carriers"] = carriers
print(json.dumps(evidence))
