"""Portable core gate. Intentionally strict while this crate has no dependencies."""
import json
import subprocess
import pathlib
import tomllib

root = pathlib.Path(__file__).resolve().parents[1]

def cargo(*args):
    subprocess.run(["cargo", *args], cwd=root, check=True)

def main():
    lock = tomllib.loads((root / "Cargo.lock").read_text())
    if [p["name"] for p in lock["package"]] != ["connect-domain"]:
        raise SystemExit("Review the new dependency edge and update the explicit allowlist")
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked", "--offline"], cwd=root))
    if any(p["dependencies"] for p in meta["packages"]):
        raise SystemExit("Unexpected dependency in the portable seed")
    cargo("fmt", "--all", "--", "--check")
    cargo("clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings")
    cargo("test", "--locked", "--workspace")
    cargo("build", "--locked", "--workspace", "--target", "wasm32-unknown-unknown")

if __name__ == "__main__":
    main()
