"""Check container source configuration against the Conftest policy."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import posixpath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "openpolicyagent/conftest@sha256:5fd81e332d7e4bc01daf3ef35371800a9a9720a30c0c37a78de0c5fbe4b6d622"
POLICY = ROOT / "security/container-policy"


def conftest(args, content=None, policy=False):
    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--network",
        "none",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        "512m",
        "--cpus",
        "1",
    ]
    if policy:
        command += ["--mount", f"type=bind,src={POLICY},dst=/policy,readonly"]
    result = subprocess.run(
        command + [IMAGE, *args],
        input=content,
        text=True,
        capture_output=True,
        timeout=180,
        check=False,
    )
    if result.returncode:
        # Scanner errors are failures, not empty/clean output.
        raise RuntimeError((result.stdout + result.stderr)[-6000:])
    return result.stdout


def parse(path, kind):
    if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(ROOT):
        raise ValueError("Policy inputs must be regular repository files")
    return json.loads(conftest(["parse", "--parser", kind, "-"], path.read_text()))


def runtime_user(instructions, overrides=None, target=None):
    stage = max(row["Stage"] for row in instructions)
    if target:
        matching = [
            r["Stage"]
            for r in instructions
            if r["Cmd"] == "from" and len(r["Value"]) == 3 and r["Value"][2] == target
        ]
        if len(matching) != 1:
            raise ValueError("Unknown build target")
        stage = matching[0]
    args, user = {}, ""
    for row in instructions:
        if row["Stage"] != stage:
            continue
        if row["Cmd"] == "arg":
            for value in row["Value"]:
                name, _, default = value.partition("=")
                args[name] = default
        elif row["Cmd"] == "user":
            user = " ".join(row["Value"])
    args.update(overrides or {})
    return re.sub(r"\$\{(\w+)\}|\$(\w+)", lambda m: str(args.get(m[1] or m[2], "?")), user)


def mount(value, base):
    if isinstance(value, str):
        parts = value.split(":")
        if len(parts) not in (1, 2, 3) or "$" in value:
            raise ValueError(
                "Use explicit long-form mount syntax for ambiguous/interpolated mounts"
            )
        source, target = ("", parts[0]) if len(parts) == 1 else parts[:2]
        options = parts[2].split(",") if len(parts) == 3 else []
        if "ro" in options and "rw" in options:
            raise ValueError("Conflicting mount access modes")
        row = {
            "type": "bind" if source.startswith((".", "/", "~")) else "volume",
            "source": source,
            "target": target,
            "read_only": "ro" in options,
            "propagation": next(
                (o for o in options if o in {"shared", "rshared", "slave", "rslave"}), ""
            ),
        }
    else:
        row = {
            "type": value.get("type", "volume"),
            "source": value.get("source", ""),
            "target": value.get("target", ""),
            "read_only": value.get("read_only", False),
            "propagation": (value.get("bind") or {}).get("propagation", ""),
        }
    if not row["target"].startswith("/") or "$" in row["target"]:
        raise ValueError("Mount targets must be explicit absolute paths")
    row["target"] = posixpath.normpath(row["target"])
    if row["type"] not in {"bind", "volume", "tmpfs"} or type(row["read_only"]) is not bool:
        raise ValueError("Unsupported mount type or non-boolean read_only")
    source = row["source"]
    if row["type"] == "bind" and source.startswith("."):
        resolved = (base / source).resolve()
        row["escapes_repository"] = not resolved.is_relative_to(ROOT) or resolved == ROOT
    else:
        row["escapes_repository"] = False
    return row


def bases(instructions):
    """External FROM images; references to earlier build stages are not pulled."""
    stages, rows = set(), []
    for row in instructions:
        if row["Cmd"] != "from":
            continue
        image = row["Value"][0]
        if image.lower() not in stages and image != "scratch":
            rows.append(image)
        if len(row["Value"]) == 3:
            stages.add(row["Value"][2].lower())
    return rows


def environment_value(spec, key):
    """One named, non-secret setting; the rest of the environment is never read."""
    env = spec.get("environment") or {}
    if isinstance(env, list):
        env = dict(item.partition("=")[::2] for item in env)
    value = env.get(key)
    return None if value is None else str(value)


def networks(spec):
    value = spec.get("networks") or []
    return sorted(value if isinstance(value, list) else value.keys())


IMAGE_REFERENCE = re.compile(r"^(?P<name>.+?)(?::[^:/@]+)?@(?P<digest>sha256:[0-9a-f]{64})$")
# How the inventory writes an image that sets no user: such a container starts as root.
ROOT_USER = "root"


def image_default_user(reference):
    """The user a local copy of the image starts as (its `Config.User`), or None when the
    image is not on this host. Looked up by digest: the tag in a reference is a label."""
    match = IMAGE_REFERENCE.match(reference)
    if not match:
        raise ValueError(f"{reference}: an inventory image must be pinned by digest")
    result = subprocess.run(
        [
            "docker",
            "image",
            "inspect",
            "--format",
            "{{json .Config.User}}",
            f"{match['name']}@{match['digest']}",
        ],
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )
    if result.returncode:
        if "no such image" in result.stderr.lower():
            return None
        raise RuntimeError(result.stderr[-2000:])
    return json.loads(result.stdout) or ROOT_USER


def verify_image_users(image_users, pull=False):
    """Hold every `image_users` entry to the image itself. The entry is what a service gets
    when the compose file sets no `user`, so a wrong one would pass a root container. Returns
    the references that could not be checked because the image is not on this host."""
    wrong, absent = [], []
    for reference, recorded in sorted(image_users.items()):
        actual = image_default_user(reference)
        if actual is None and pull:
            match = IMAGE_REFERENCE.match(reference)
            subprocess.run(
                ["docker", "pull", "--quiet", f"{match['name']}@{match['digest']}"],
                capture_output=True,
                timeout=1800,
                check=True,
            )
            actual = image_default_user(reference)
        if actual is None:
            absent.append(reference)
        elif actual != recorded:
            wrong.append(f"{reference}: inventory says {recorded!r}, the image says {actual!r}")
    if wrong:
        raise ValueError("image_users does not match the images: " + "; ".join(wrong))
    return absent


def image_name(value):
    # Source-default comparison only: never load .env or expand credentials.
    return re.sub(r"\$\{[^}:]+:-([^}]*)\}", r"\1", value)


def inputs():
    files = subprocess.check_output(
        [
            "rg",
            "--files",
            "-g",
            "Dockerfile",
            "-g",
            "*.dockerfile",
            "-g",
            "*compose*.yml",
            "-g",
            "*compose*.yaml",
            "-g",
            "!research/**",
        ],
        cwd=ROOT,
        text=True,
    ).splitlines()
    dockerfiles, commands = {}, []
    for name in sorted(n for n in files if not n.endswith((".yml", ".yaml"))):
        parsed = parse(ROOT / name, "dockerfile")
        instructions = [r for stage in parsed for r in stage]
        dockerfiles[name] = instructions
        for row in instructions:
            if row["Cmd"] == "run":
                commands.append({"file": name, "command": " ".join(row["Value"])})
            if row["Cmd"] in {"copy", "add"}:
                for flag in row["Flags"] or []:
                    if flag.startswith("--chmod="):
                        commands.append(
                            {
                                "file": name,
                                "command": "chmod " + flag.split("=", 1)[1] + " COPY_TARGET",
                            }
                        )
                if not any(f.startswith("--from=") for f in row["Flags"] or []):
                    for source in row["Value"][:-1]:
                        if source.endswith(".sh"):
                            script = (ROOT / name).parent / source
                            if script.is_file() and script.resolve().is_relative_to(ROOT):
                                commands.append(
                                    {
                                        "file": str(script.relative_to(ROOT)),
                                        "command": script.read_text(),
                                    }
                                )
    config = json.loads((POLICY / "inventory.json").read_text())
    documents = {
        name: parse(ROOT / name, "yaml") for name in files if name.endswith((".yml", ".yaml"))
    }
    if not dockerfiles or not documents:
        raise ValueError("No container inputs discovered")
    for name, doc in documents.items():
        if doc.get("include"):
            raise ValueError(f"{name}: Compose includes require explicit policy support")
        for spec in doc["services"].values():
            if any(spec.get(key) for key in ("extends", "configs", "secrets")):
                raise ValueError(
                    f"{name}: inherited/config/secret mounts require explicit policy support"
                )
    builds, built_from = {}, {}
    # Resolve image-only test/provisioner services against their repository build definitions.
    for name, doc in documents.items():
        for service, spec in doc["services"].items():
            build = spec.get("build")
            if not build:
                continue
            build = {"context": build} if isinstance(build, str) else build
            path = (
                (ROOT / name).parent / build["context"] / build.get("dockerfile", "Dockerfile")
            ).resolve()
            key = str(path.relative_to(ROOT))
            user = runtime_user(dockerfiles[key], build.get("args"), build.get("target"))
            builds[image_name(spec.get("image", ROOT.name + "-" + service))] = user
            built_from[image_name(spec.get("image", ROOT.name + "-" + service))] = key
    services = []
    for name, doc in sorted(documents.items()):
        for service, spec in doc["services"].items():
            build = spec.get("build")
            image = image_name(spec.get("image", ROOT.name + "-" + service))
            # An image this repository does not build takes its default user from the
            # inventory, and must be there: an unlisted image is refused by name here, not
            # passed to the policy as an unknown user.
            inferred = builds.get(image)
            if inferred is None and not build:
                if image not in config["image_users"]:
                    raise ValueError(
                        f"{name}:{service}: {image} is not in the inventory's image_users"
                    )
                inferred = config["image_users"][image]
            dockerfile = built_from.get(image, "")
            if build:
                build = {"context": build} if isinstance(build, str) else build
                path = (
                    (ROOT / name).parent / build["context"] / build.get("dockerfile", "Dockerfile")
                ).resolve()
                dockerfile = str(path.relative_to(ROOT))
                inferred = runtime_user(
                    dockerfiles[dockerfile], build.get("args"), build.get("target")
                )
            services.append(
                {
                    "id": name + ":" + service,
                    "user": str(spec.get("user", inferred)),
                    **{
                        k: spec.get(k)
                        for k in (
                            "privileged",
                            "cap_add",
                            "cap_drop",
                            "security_opt",
                            "pid",
                            "ipc",
                            "network_mode",
                            "cgroup",
                            "devices",
                            "volumes_from",
                            "userns_mode",
                        )
                    },
                    "mounts": [mount(v, (ROOT / name).parent) for v in spec.get("volumes", [])],
                    "image": image,
                    "dockerfile": dockerfile,
                    "networks": networks(spec),
                    "revocation_file": environment_value(spec, "AUTH_REVOCATIONS_FILE"),
                    "bolt_tls": environment_value(spec, "NEO4J_server_bolt_tls__level"),
                }
            )
        for service in services:
            if not service["id"].startswith(name + ":"):
                continue
            spec = doc["services"][service["id"].split(":", 1)[1]]
            scratch = spec.get("tmpfs", [])
            scratch = [scratch] if isinstance(scratch, str) else scratch
            for value in scratch:
                target, _, options = value.partition(":")
                if any(flag in options.split(",") for flag in ("suid", "dev")):
                    raise ValueError(f"{service['id']}: tmpfs suid/dev options are forbidden")
                service["mounts"].append(
                    mount({"type": "tmpfs", "target": target}, (ROOT / name).parent)
                )
        for volume, options in (doc.get("volumes") or {}).items():
            if options and options.get("name"):
                raise ValueError(
                    f"{name}: volume alias {volume} requires explicit storage-owner review"
                )
            if options and (
                options.get("driver_opts")
                or options.get("driver", "local") != "local"
                or options.get("external")
            ):
                raise ValueError(
                    f"{name}: volume {volume} needs explicit review of its backing storage"
                )
    return {
        "dockerfiles": [
            {"path": p, "user": runtime_user(rows), "bases": bases(rows)}
            for p, rows in dockerfiles.items()
        ],
        "services": services,
        "commands": commands,
        "exceptions": config["exceptions"],
        "revocation_dockerfiles": config["revocation_dockerfiles"],
        "network_members": config["network_members"],
    }


def runtime_inputs():
    """Inspect only the selected Compose project's security fields; never container env."""
    project = os.environ.get("COMPOSE_PROJECT_NAME", ROOT.name)
    ids = subprocess.check_output(
        [
            "docker",
            "ps",
            "--filter",
            "label=com.docker.compose.project=" + project,
            "--format",
            "{{.ID}}",
        ],
        text=True,
        timeout=30,
    ).splitlines()
    if not ids:
        raise ValueError("No running project containers; runtime audit is not a pass")
    fields = {
        "user": ".Config.User",
        "privileged": ".HostConfig.Privileged",
        "cap_add": ".HostConfig.CapAdd",
        "cap_drop": ".HostConfig.CapDrop",
        "security_opt": ".HostConfig.SecurityOpt",
        "pid": ".HostConfig.PidMode",
        "ipc": ".HostConfig.IpcMode",
        "network_mode": ".HostConfig.NetworkMode",
        "cgroup": ".HostConfig.CgroupnsMode",
        "devices": ".HostConfig.Devices",
        "volumes_from": ".HostConfig.VolumesFrom",
        "mounts": ".Mounts",
        "tmpfs": ".HostConfig.Tmpfs",
        "userns_mode": ".HostConfig.UsernsMode",
    }
    template = "{" + ",".join(json.dumps(k) + ":{{json " + v + "}}" for k, v in fields.items())
    template += ',"service":{{json (index .Config.Labels "com.docker.compose.service")}}}'
    rows = subprocess.check_output(
        ["docker", "inspect", "--format", template, *ids], text=True, timeout=30
    )
    services = []
    for line in rows.splitlines():
        service = json.loads(line)
        service["id"] = "docker-compose.yml:" + service.pop("service")
        service["security_opt"] = [v.replace("=", ":", 1) for v in service["security_opt"] or []]
        mounts = []
        for item in service["mounts"]:
            source = (
                item.get("Name", "").removeprefix(project + "_")
                if item["Type"] == "volume"
                else item["Source"]
            )
            mounts.append(
                {
                    "type": item["Type"],
                    "source": source,
                    "target": posixpath.normpath(item["Destination"]),
                    "read_only": not item["RW"],
                    "propagation": item.get("Propagation", ""),
                    "escapes_repository": False,
                }
            )
        for target, options in (service.pop("tmpfs") or {}).items():
            if any(flag in options.split(",") for flag in ("suid", "dev")):
                raise ValueError("Runtime tmpfs permits suid/dev")
            mounts.append(mount({"type": "tmpfs", "target": target}, ROOT))
        service["mounts"] = mounts
        services.append(service)
    config = json.loads((POLICY / "inventory.json").read_text())
    # Runtime binds have absolute sources. Permit only exact source declarations already reviewed in source.
    source_inputs = inputs()
    conftest(
        ["test", "--parser", "json", "--policy", "/policy", "-"],
        json.dumps(source_inputs),
        policy=True,
    )
    exceptions = config["exceptions"]
    for service in source_inputs["services"]:
        for item in service["mounts"]:
            if item["type"] == "bind" and item["source"].startswith(".") and item["read_only"]:
                compose_file = service["id"].split(":", 1)[0]
                approved = {
                    "source": str(((ROOT / compose_file).parent / item["source"]).resolve()),
                    "target": item["target"],
                    "read_only": True,
                }
                exception = exceptions.setdefault(
                    service["id"],
                    {"reason": "Exact read-only repository configuration bind", "mounts": []},
                )
                exception.setdefault("mounts", []).append(approved)
    return {"services": services, "dockerfiles": [], "commands": [], "exceptions": exceptions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", action="store_true", help="Run policy regression fixtures")
    parser.add_argument(
        "--runtime", action="store_true", help="Read-only audit of running project containers"
    )
    parser.add_argument(
        "--pull",
        action="store_true",
        help="Pull inventory images that are not on this host before checking their users",
    )
    args = parser.parse_args()
    try:
        if not args.verify and not args.runtime:
            config = json.loads((POLICY / "inventory.json").read_text())
            absent = verify_image_users(config["image_users"], pull=args.pull)
            if absent:
                # Not a failure: the check must run on a host that has not pulled every
                # image. It is said aloud so that an unchecked entry is never a silent one.
                print(
                    f"container-policy: {len(absent)} inventory image(s) not on this host, "
                    "default user not checked (--pull fetches them): " + ", ".join(absent),
                    file=sys.stderr,
                )
        if args.verify:
            print(
                conftest(["verify", "--policy", "/policy", "--show-builtin-errors"], policy=True),
                end="",
            )
        else:
            result = conftest(
                ["test", "--parser", "json", "--policy", "/policy", "-"],
                json.dumps(runtime_inputs() if args.runtime else inputs()),
                policy=True,
            )
            print(result, end="")
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
        RuntimeError,
    ) as exc:
        print(f"container-policy: FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
