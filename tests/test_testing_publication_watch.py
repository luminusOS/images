import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import Mock, call
from urllib.parse import parse_qs, urlsplit

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / ".github/scripts/workflow"))
import testing_publication_watch as watch

NOW = datetime(2026, 12, 28, 12, tzinfo=UTC)
REPO = "luminusOS/images"


def publication(run_id, status="completed", conclusion="success", **overrides):
    return {
        "id": run_id,
        "display_title": "Testing candidate publication",
        "event": "workflow_dispatch",
        "head_branch": "main",
        "run_attempt": 1,
        "status": status,
        "conclusion": conclusion,
        "created_at": "2026-12-28T06:00:00Z",
        "run_started_at": "2026-12-28T06:00:00Z",
    } | overrides


class PublicationWatchTests(unittest.TestCase):
    def test_monitor_scopes_alerts_to_publications_and_honours_the_grace_period(self):
        runs = [
            publication(1, "waiting", None),
            publication(2, "pending", None, run_started_at=None),
            publication(3, conclusion="failure"),
            publication(4, conclusion="cancelled"),
            publication(5, conclusion="timed_out"),
            publication(6),
            publication(7, conclusion="failure", display_title="Image Publication"),
            publication(8, conclusion="failure", head_branch="release/45"),
            publication(9, conclusion="failure", event="pull_request"),
            publication(
                10,
                "waiting",
                None,
                created_at="2026-12-28T06:00:01Z",
                run_started_at="2026-12-28T07:00:00Z",
            ),
            publication(11, "waiting", None, run_started_at="2026-12-28T08:00:00Z"),
        ]
        github = Mock(repository=REPO)
        github.api.return_value = {"workflow_runs": runs}
        self.assertEqual(set(watch.incidents(github, NOW)), {1, 2, 3, 4, 5, 11})

    def test_no_issue_requests_until_github_reports_a_failure(self):
        github = Mock(repository=REPO)
        for conclusion in (None, "success"):
            with self.subTest(conclusion=conclusion):
                github.api.reset_mock()
                github.api.side_effect = [
                    {"workflow_runs": [publication(123, conclusion=conclusion)]}
                ]
                watch.report(github, NOW)
                github.api.assert_called_once()
                self.assertTrue(github.api.call_args.args[0].startswith("actions/"))

    def test_watch_reads_later_pages_and_stops_at_the_history_boundary(self):
        github = Mock(repository=REPO)
        first = [publication(n) for n in range(101, 201)]
        old = publication(19, conclusion="failure", created_at="2026-10-01T00:00:00Z")
        boundary = publication(
            100, conclusion="failure", created_at="2026-11-23T12:00:00Z"
        )
        github.api.side_effect = [
            {"workflow_runs": first},
            {"workflow_runs": [boundary, *([old] * 99)]},
        ]
        self.assertEqual(set(watch.incidents(github, NOW)), {100})
        self.assertEqual(github.api.call_count, 2)
        for page, request in enumerate(github.api.call_args_list, 1):
            url = urlsplit(request.args[0])
            self.assertEqual(url.path, "actions/workflows/publish.yml/runs")
            query = parse_qs(url.query)
            self.assertEqual(query["branch"], ["main"])
            self.assertEqual(query["event"], ["workflow_dispatch"])
            self.assertEqual(query["created"], [">=2026-11-23T12:00:00Z"])
            self.assertEqual(query["page"], [str(page)])

    def test_successful_retry_does_not_open_an_issue_for_a_recovered_failure(self):
        github = Mock(repository=REPO)
        github.api.return_value = {"workflow_runs": [publication(123, run_attempt=2)]}
        self.assertFalse(watch.incidents(github, NOW))
        github.api.assert_called_once()

    def test_queued_retry_without_a_runner_uses_the_attempt_creation_time(self):
        retry = publication(
            123,
            "queued",
            None,
            run_attempt=2,
            run_started_at=None,
            created_at="2026-12-27T08:00:00Z",
        )
        for created, overdue in (
            ("2026-12-28T06:00:01Z", False),
            ("2026-12-28T06:00:00Z", True),
        ):
            with self.subTest(created=created):
                github = Mock(repository=REPO)
                github.api.side_effect = [
                    {"workflow_runs": [retry]},
                    retry | {"created_at": created},
                ]
                self.assertEqual(123 in watch.incidents(github, NOW), overdue)
                github.api.assert_any_call("actions/runs/123/attempts/2")

    def test_acknowledged_delay_is_updated_once_if_publication_later_fails(self):
        issues = []
        comments = []
        writes = []
        run = publication(123, "waiting", None)
        github = Mock(repository=REPO)

        def api(path, *args):
            if path.startswith("actions/"):
                return {"workflow_runs": [run]}
            if path.startswith("issues?"):
                self.assertIn("state=all", path)
                self.assertIn("creator=github-actions%5Bbot%5D", path)
                return [[], issues]
            if path.startswith("issues/9/comments?"):
                return [comments]
            writes.append(path)
            if path == "issues/9":
                self.assertIn("state=open", args)
                issues[0]["state"] = "open"
                return issues[0]
            body = next(
                arg.removeprefix("body=") for arg in args if arg.startswith("body=")
            )
            self.assertIn(
                f"https://github.com/{REPO}/actions/runs/123/attempts/1", body
            )
            entry = {
                "number": 9,
                "body": body,
                "state": "open",
                "user": {"login": "github-actions[bot]"},
            }
            if path == "issues":
                issues.append(entry)
            else:
                self.assertEqual(path, "issues/9/comments")
                comments.append(entry)
            return entry

        github.api.side_effect = api
        watch.report(github, NOW)
        self.assertEqual(writes, ["issues"])
        issues[0]["state"] = "closed"
        acknowledged = "Checked the release:\r\n" + issues[0]["body"].replace(
            "\n", "\r\n"
        )
        issues[0]["body"] = acknowledged
        watch.report(github, NOW)
        self.assertEqual(writes, ["issues"])
        run.update(status="completed", conclusion="failure")
        comments.append(
            {
                "body": "<!-- testing-publication:123:1:ended -->",
                "user": {"login": "reader"},
            }
        )
        watch.report(github, NOW)
        self.assertEqual(issues[0]["state"], "open")
        self.assertIn("`failure`", comments[-1]["body"])
        self.assertEqual(issues[0]["body"], acknowledged)
        self.assertEqual(writes, ["issues", "issues/9", "issues/9/comments"])
        issues[0]["state"] = "closed"
        watch.report(github, NOW)
        self.assertEqual(writes, ["issues", "issues/9", "issues/9/comments"])

    def test_failed_retry_reopens_the_latest_acknowledged_issue_once(self):
        issue = {
            "number": 9,
            "body": "<!-- testing-publication:123 -->\n<!-- testing-publication:123:1:ended -->",
            "state": "closed",
            "user": {"login": "github-actions[bot]"},
        }
        runs = {
            "workflow_runs": [publication(123, conclusion="failure", run_attempt=2)]
        }
        issues = [[issue], [issue | {"number": 7}]]
        github = Mock(repository=REPO)
        github.api.side_effect = [runs, issues, [[]], {}, {}]
        watch.report(github, NOW)
        self.assertEqual(
            github.api.call_args_list[-2],
            call("issues/9", "--method", "PATCH", "-f", "state=open"),
        )
        path, flag, body = github.api.call_args.args
        self.assertEqual((path, flag), ("issues/9/comments", "-f"))
        self.assertIn("<!-- testing-publication:123:2:ended -->", body)
        self.assertIn("/actions/runs/123/attempts/2", body)
        comment = {"user": issue["user"], "body": body.removeprefix("body=")}
        github.api.side_effect = [runs, issues, [[], [comment]]]
        watch.report(github, NOW)
        self.assertEqual(github.api.call_count, 8)

    def test_unrelated_issue_and_pull_request_cannot_be_reopened_by_marker(self):
        entry = {
            "body": "<!-- testing-publication:123 -->",
            "number": 7,
            "state": "closed",
            "user": {"login": "reader"},
        }
        pr = entry | {"pull_request": {}, "user": {"login": "github-actions[bot]"}}
        github = Mock(repository=REPO)
        github.api.side_effect = [
            {"workflow_runs": [publication(123, conclusion="failure")]},
            [[entry, pr]],
            {"number": 10},
        ]
        watch.report(github, NOW)
        self.assertEqual(github.api.call_args.args[0], "issues")

    def test_watch_is_scheduled_independently_of_publication_jobs(self):
        workflows = ROOT / ".github/workflows"
        chain = yaml.load(
            (workflows / "testing-release-chain.yml").read_text(),
            Loader=yaml.BaseLoader,
        )
        self.assertTrue(chain["on"]["schedule"])
        job = chain["jobs"]["monitor"]
        self.assertIn("github.event_name == 'schedule'", job["if"])
        self.assertIn("github.repository_id == '1118572971'", job["if"])
        self.assertIn("github.ref == 'refs/heads/main'", job["if"])
        self.assertEqual(job["steps"][0]["with"]["persist-credentials"], "false")
        self.assertIn("workflow_run.id || 'monitor'", chain["concurrency"]["group"])
        self.assertNotIn("needs", job)
        self.assertNotIn("environment", job)
        self.assertEqual(
            job["permissions"],
            {"actions": "read", "contents": "read", "issues": "write"},
        )
        publisher = yaml.load(
            (workflows / "publish.yml").read_text(), Loader=yaml.BaseLoader
        )
        title = publisher["run-name"].split("&&")[-1].split("||")[0].strip()
        self.assertEqual(title, f"'{watch.PUBLICATION_NAME}'")
        for match in (
            "github.event_name == 'workflow_dispatch'",
            "inputs.channel == 'testing'",
            "inputs.candidate_run_id != ''",
            "inputs.validation_run_id != ''",
            "!inputs.inert_r2_probe",
        ):
            self.assertIn(match, publisher["run-name"])
