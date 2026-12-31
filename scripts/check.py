"""Workspace gate: enforces explicit crate allowlist, acyclic layering, fmt, clippy,
native tests, and wasm32-unknown-unknown builds for all portable crates."""
import json
import pathlib
import subprocess

root = pathlib.Path(__file__).resolve().parents[1]

PORTABLE_CRATES = ["connect-domain", "connect-protocol", "connect-sdk"]

# Explicit direct-dependency allowlist per workspace crate.
ALLOWED_DIRECT_DEPS = {
    "connect-domain": set(),
    "connect-protocol": {
        "base64",
        "connect-domain",
        "ed25519-dalek",
        "hex",
        "p256",
        "serde",
        "serde_json",
        "sha2",
        "subtle",
        "thiserror",
    },
    "connect-sdk": {
        "connect-domain",
        "connect-protocol",
        "serde",
        "serde_json",
        "thiserror",
    },
    "connect-runtime": {
        "base64",
        "connect-domain",
        "connect-protocol",
        "connect-sdk",
        "ed25519-dalek",
        "getrandom",
        "hex",
        "iroh",
        "serde",
        "serde_json",
        "sha2",
        "thiserror",
        "tokio",
    },
    "connect-cli": {
        "clap",
        "connect-domain",
        "connect-protocol",
        "connect-runtime",
        "connect-sdk",
        "ed25519-dalek",
        "hex",
        "iroh",
        "serde",
        "serde_json",
        "tokio",
    },
}


def cargo(*args):
    subprocess.run(["cargo", *args], cwd=root, check=True)


def check_dependency_graph():
    meta = json.loads(
        subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked", "--offline"],
            cwd=root,
        )
    )
    workspace_ids = set(meta["workspace_members"])
    for pkg in meta["packages"]:
        if pkg["id"] not in workspace_ids:
            continue
        name = pkg["name"]
        if name not in ALLOWED_DIRECT_DEPS:
            raise SystemExit(f"Unexpected workspace crate: {name}")
        allowed = ALLOWED_DIRECT_DEPS[name]
        found = {d["name"] for d in pkg["dependencies"]}
        extra = found - allowed
        if extra:
            raise SystemExit(
                f"Disallowed direct dependencies in {name}: {sorted(extra)}"
            )
    print(f"Dependency allowlist check passed for {sorted(ALLOWED_DIRECT_DEPS)}")


def main():
    check_dependency_graph()
    cargo("fmt", "--all", "--", "--check")
    cargo("clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings")
    cargo("test", "--locked", "--workspace")
    for crate in PORTABLE_CRATES:
        cargo("build", "--locked", "-p", crate, "--target", "wasm32-unknown-unknown")


if __name__ == "__main__":
    main()
