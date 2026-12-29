import os
import re
from datetime import UTC, datetime, timedelta
from itertools import count

from release_chain import GitHub

PUBLICATION_NAME = "Testing candidate publication"
HISTORY = timedelta(days=35)
OVERDUE = timedelta(hours=6)


def incident_for_run(github, run, now):
    number = run["run_attempt"]
    if number > 1 and run["status"] != "completed":
        # The runs list keeps the original creation time across retries.
        run = github.api(f"actions/runs/{run['id']}/attempts/{number}")
    if run["status"] == "completed":
        if run["conclusion"] in (None, "success"):
            return None
        return (
            number,
            "ended",
            (
                f"ended with `{run['conclusion']}`. "
                "Check which writes completed before retrying."
            ),
        )
    if now - datetime.fromisoformat(run["created_at"]) >= OVERDUE:
        return (
            number,
            "overdue",
            (
                f"is still `{run['status']}` after six hours. "
                "If GitHub is waiting for approval, review the pending deployment."
            ),
        )
    return None


def incidents(github, now):
    cutoff = now - HISTORY
    found = {}
    for page in count(1):
        runs = github.api(
            "actions/workflows/publish.yml/runs?branch=main&event=workflow_dispatch"
            f"&created=%3E%3D{cutoff:%Y-%m-%dT%H:%M:%SZ}&per_page=100&page={page}"
        )["workflow_runs"]
        recent = [r for r in runs if datetime.fromisoformat(r["created_at"]) >= cutoff]
        for run in recent:
            if (
                run["event"] != "workflow_dispatch"
                or run["head_branch"] != "main"
                or run["display_title"] != PUBLICATION_NAME
            ):
                continue
            if incident := incident_for_run(github, run, now):
                found[run["id"]] = incident
        if len(runs) < 100 or len(recent) < len(runs):
            return found


def bot_entries(github, path):
    for page in github.api(path, "--paginate", "--slurp"):
        for entry in page:
            if (entry.get("user") or {}).get("login") == "github-actions[bot]":
                yield entry


def already_reported(github, issue, event):
    if event in (issue["body"] or "").splitlines():
        return True
    path = f"issues/{issue['number']}/comments?per_page=100"
    return any(
        event in (comment["body"] or "").splitlines()
        for comment in bot_entries(github, path)
    )


def report(github, now):
    found = incidents(github, now)
    if not found:
        return
    since = (now - HISTORY).strftime("%Y-%m-%dT%H:%M:%SZ")
    path = (
        "issues?state=all&creator=github-actions%5Bbot%5D"
        f"&since={since}&sort=created&direction=desc&per_page=100"
    )
    issues = {}
    for issue in bot_entries(github, path):
        if "pull_request" in issue:
            continue
        for line in (issue["body"] or "").splitlines():
            if re.fullmatch(r"<!-- testing-publication:[0-9]+ -->", line):
                issues.setdefault(line, issue)
    for run_id, (attempt, condition, reason) in found.items():
        marker = f"<!-- testing-publication:{run_id} -->"
        event = f"<!-- testing-publication:{run_id}:{attempt}:{condition} -->"
        url = f"https://github.com/{github.repository}/actions/runs/{run_id}"
        body = (
            f"{event}\nAs of {now:%Y-%m-%d %H:%M UTC}, "
            f"[attempt {attempt}]({url}/attempts/{attempt}) of "
            f"[testing publication {run_id}]({url}) {reason}"
        )
        issue = issues.get(marker)
        if issue is None:
            issue = github.api(
                "issues",
                "-f",
                f"title=Testing publication {run_id} needs attention",
                "-f",
                f"body={marker}\n{body}",
            )
        else:
            if already_reported(github, issue, event):
                continue
            path = f"issues/{issue['number']}"
            if issue["state"] == "closed":
                github.api(path, "--method", "PATCH", "-f", "state=open")
            github.api(f"{path}/comments", "-f", f"body={body}")
        print(f"Reported publication {run_id} in issue #{issue['number']}")


if __name__ == "__main__":
    report(GitHub(os.environ["GITHUB_REPOSITORY"]), datetime.now(UTC))
