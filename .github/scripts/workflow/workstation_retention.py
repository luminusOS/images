"""Connect the historical Workstation pack to the private R2 transport."""

import importlib.util
import json
import os
import sys
from pathlib import Path


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, Path(__file__).with_name(name + ".py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


executor = load("historical_workstation_executor")
transport = load("workstation_transport")


def identity(env):
    executor.historical.validate_context(env)
    if env.get("GITHUB_WORKFLOW_SHA") != env["GITHUB_SHA"]:
        raise ValueError("workflow and source revision differ")
    result = {
        "repository_id": env["GITHUB_REPOSITORY_ID"],
        "run_id": env["GITHUB_RUN_ID"],
        "run_attempt": env["GITHUB_RUN_ATTEMPT"],
        "workflow_sha": env["GITHUB_WORKFLOW_SHA"],
    }
    transport.object_key(result)
    return result


def pack_path(env):
    path = executor.workspace(env)
    return path.parent / (path.name + "-transport")


def subject_path(env):
    return Path(env["RUNNER_TEMP"]) / "workstation-readback" / "workstation-oci.zip"


def facts_for(env):
    run = identity(env)
    facts = json.loads(env["WORKSTATION_FACTS"])
    transport.validate_facts(run, facts)
    return run, facts


def upload(env, *, client=None):
    run, facts = facts_for(env)
    transport.upload(run, facts, pack_path(env), transport=client)


def download(env, *, client=None):
    run, facts = facts_for(env)
    transport.download(run, facts, subject_path(env).parent, transport=client)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 2 or sys.argv[1] not in ("upload", "download"):
            raise ValueError("invalid operation")
        (upload if sys.argv[1] == "upload" else download)(os.environ)
    except Exception:  # noqa: BLE001 - Do not log private data or credentials.
        raise SystemExit("private workstation retention failed") from None
