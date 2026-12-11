"""The canary workflow's security rules: python3 -m unittest discover -s scripts

Canary jobs install and run unreviewed releases, so they must hold no secrets,
get a read-only token, and neither restore nor save the Actions cache. The
Slack secrets are used only by the notify job, through the `slack` environment
(restricted to main in the repository settings), and that job runs only this
repository's own code. These tests fail if a workflow change breaks any of it.

A repository's token cannot list organization secrets. Instead one job compares
the `secrets` context's values inside one expression: `no-secrets` in
`secrets.yml` each day, on pushes to `main` and on pull requests, and
`secrets-gate` in `canary.yml` before planning, so no canary job starts while a
secret other than `github_token` is visible. No workflow may contain
`toJSON(secrets)`: GitHub holds any run of a workflow file that contains it. On
Dependabot pull request runs, the context holds Dependabot secrets in place of
Actions secrets. So those runs fail on any Dependabot secret
visible to this repository. Fork pull request runs get only `github_token`, so
they prove nothing. Codespaces and Copilot agent organization secrets are not
covered: they do not reach Actions runs.
"""

import copy
import json
import os
import re
import shutil
import subprocess
import unittest

import notify

WORKFLOWS = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, ".github", "workflows")
SECRETS = re.compile(r"(?<![\w.-])secrets(?![\w-])")
# Expressions are case-insensitive and allow spaces inside the call.
TOJSON_SECRETS = re.compile(r"tojson\s*\(\s*secrets\s*\)", re.IGNORECASE)
# A status function in a job's `if:` replaces the default success() check, so
# the job could run after a job it needs failed.
STATUS_FUNCTION = re.compile(r"\b(always|success|failure|cancelled)\s*\(", re.IGNORECASE)

# The one form of the check, in both secrets.yml and canary.yml. Only `true` or
# `false` leaves the expression; no step names a secret.
NO_SECRETS_ENV = {"OTHER_SECRET_VISIBLE": "${{ join(secrets.*, '') != secrets.GITHUB_TOKEN }}"}
NO_SECRETS_STEP_IF = "env.OTHER_SECRET_VISIBLE == 'true'"
# What canary.yml's copy adds: permissions on the job (top level in
# secrets.yml), the skip on Slack-only dispatches, and the attempt it ran in.
CANARY_GATE_ONLY = ("permissions", "if", "outputs")
SLACK_ONLY_SKIP = "${{ !inputs.test_slack && !inputs.repost_run }}"

# The canary job installs through these shared actions; setup-uv is the only
# step that reaches the Actions cache, so every call must set actions-cache none.
SHARED_ACTIONS = {
    "meridianlabs-ai/actions/setup-uv",
    "meridianlabs-ai/actions/install-python-dependencies",
}


def load(name):
    path = os.path.join(WORKFLOWS, name)
    # yq is preinstalled on GitHub's Ubuntu runners, so CI needs no packages.
    if shutil.which("yq"):
        return json.loads(subprocess.check_output(["yq", "-o=json", ".", path]))
    try:
        import yaml
    except ImportError:
        raise unittest.SkipTest("needs yq or PyYAML to read the workflow")
    with open(path) as f:
        return yaml.safe_load(f)


def raw(name):
    # The warning lives in comments, which yq and PyYAML drop, so read the text.
    with open(os.path.join(WORKFLOWS, name)) as f:
        return f.read()


def workflow_files():
    return sorted(f for f in os.listdir(WORKFLOWS) if f.endswith((".yml", ".yaml")))


def assert_the_no_secrets_check(test, job):
    """The job's env holds the one boolean, its only step runs when that is
    `true` and fails, and nothing else in the job names a secret or gets a
    permission, an environment or an action."""
    test.assertEqual(job["env"], NO_SECRETS_ENV)
    test.assertEqual(job.get("permissions", {}), {})
    test.assertNotIn("environment", job)
    test.assertNotIn("needs", job)
    test.assertNotIn("if", job)
    test.assertNotIn("continue-on-error", job)
    test.assertFalse(SECRETS.search(text(job["steps"])))
    [step] = job["steps"]
    test.assertEqual(step["if"], NO_SECRETS_STEP_IF)
    test.assertNotIn("uses", step)
    test.assertNotIn("continue-on-error", step)
    test.assertTrue(step["run"].rstrip().endswith("exit 1"))
    test.assertNotIn("self-hosted", str(job["runs-on"]))


def uses(step):
    return step.get("uses", "").split("@")[0]


def text(value):
    return json.dumps(value)


def cache_is_denied(job):
    """True if a canary job denies the Actions cache token any read or write:
    the job sets cache-mode none, and every shared-action call sets the literal
    actions-cache none (both the setup-uv and the install step fix it here)."""
    if job.get("cache-mode") != "none":
        return False
    for step in job.get("steps", []):
        if uses(step) in SHARED_ACTIONS and (step.get("with") or {}).get("actions-cache") != "none":
            return False
    return True


# Distinctive phrases of the job's warning comment.
WARNING_PHRASES = (
    "unlocked install",
    "newest release",
    "can be malicious",
    "Do not give this job a secret",
    "deployment environment",
    "write permissions",
    "scripts/test_workflow.py fails",
)


def has_warning_comment(workflow_text):
    """True if the comment block directly above the canary job carries the
    unlocked-install warning. The comment text is normalized (the leading # and
    line breaks dropped) so a phrase that wraps across lines still matches."""
    lines = workflow_text.splitlines()
    if "  canary:" not in lines:
        return False
    words = []
    for line in reversed(lines[: lines.index("  canary:")]):
        stripped = line.lstrip()
        if not stripped.startswith("#"):
            break
        words.insert(0, stripped.lstrip("#").strip())
    comments = " ".join(words)
    return all(phrase in comments for phrase in WARNING_PHRASES)


class CanaryWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = load("canary.yml")
        cls.jobs = cls.workflow["jobs"]

    def test_the_jobs_are_the_ones_these_rules_cover(self):
        # A new job must be classified here before it can run.
        self.assertEqual(set(self.jobs), {"secrets-gate", "plan", "canary", "notify"})

    def test_no_canary_job_starts_unless_the_secrets_check_passes(self):
        # The canary jobs need plan, so they wait on it too.
        assert_the_no_secrets_check(self, {k: v for k, v in self.jobs["secrets-gate"].items() if k not in ("if", "outputs")})
        self.assertIn(self.jobs["plan"]["needs"], ("secrets-gate", ["secrets-gate"]))
        self.assertIn("plan", self.jobs["canary"]["needs"])
        for name in ("plan", "canary"):
            with self.subTest(job=name):
                self.assertFalse(STATUS_FUNCTION.search(str(self.jobs[name].get("if", ""))))

    def test_only_a_slack_only_dispatch_skips_the_secrets_check(self):
        # Skipping it skips planning and every canary through `needs`.
        self.assertEqual(self.jobs["secrets-gate"]["if"], SLACK_ONLY_SKIP)
        self.assertNotIn("if", self.jobs["plan"])

    def test_a_canary_job_fails_before_any_install_unless_the_check_ran_in_its_attempt(self):
        # A re-run of failed or single jobs keeps the earlier attempt's
        # secrets-gate and plan results; the canary job must notice.
        self.assertEqual(self.jobs["secrets-gate"]["outputs"], {"run-attempt": "${{ github.run_attempt }}"})
        self.assertIn("secrets-gate", self.jobs["canary"]["needs"])
        first = self.jobs["canary"]["steps"][0]
        # notify.py and plan.py find the jobs this step refused by its name.
        self.assertEqual(first["name"], notify.ATTEMPT_CHECK)
        self.assertEqual(first["if"], "${{ needs.secrets-gate.outputs.run-attempt != github.run_attempt }}")
        self.assertNotIn("uses", first)
        self.assertNotIn("continue-on-error", first)
        self.assertIn("Re-run all jobs", first["run"])
        self.assertTrue(first["run"].rstrip().endswith("exit 1"))
        # The tested checkout isn't there yet, so not the job's default directory.
        self.assertEqual(first["working-directory"], "${{ github.workspace }}")

    def test_the_default_token_is_read_only(self):
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})

    def test_only_notify_uses_secrets(self):
        # Besides the secrets-gate check, which only compares them (above).
        self.assertFalse(SECRETS.search(text({k: v for k, v in self.workflow.items() if k != "jobs"})))
        for name in ("plan", "canary"):
            with self.subTest(job=name):
                self.assertFalse(SECRETS.search(text(self.jobs[name])), f"{name} references secrets")
                self.assertNotIn("environment", self.jobs[name])

    def test_planning_and_canary_jobs_get_no_extra_permissions(self):
        # The planner may read Actions history (to re-check red nightly
        # canaries every 2 hours); canary jobs get nothing beyond reading code.
        self.assertIn(
            self.jobs["plan"].get("permissions", {"contents": "read"}),
            ({"contents": "read"}, {}, {"actions": "read", "contents": "read"}),
        )
        self.assertIn(self.jobs["canary"].get("permissions", {"contents": "read"}), ({"contents": "read"}, {}))

    def test_canary_jobs_neither_restore_nor_save_a_cache(self):
        # The job denies the Actions cache token, and every shared-action call
        # turns off setup-uv's Actions cache use.
        self.assertTrue(cache_is_denied(self.jobs["canary"]))
        for step in self.jobs["canary"]["steps"]:
            action = uses(step)
            inputs = step.get("with") or {}
            self.assertNotIn(action, {"actions/cache", "actions/cache/restore", "actions/cache/save"})
            if action in {"actions/setup-python", "actions/setup-node"}:
                self.assertNotIn("cache", inputs)
            if action == "actions/setup-node":
                self.assertIs(inputs.get("package-manager-cache"), False)

    def test_the_cache_check_fails_without_job_cache_mode(self):
        job = copy.deepcopy(self.jobs["canary"])
        job.pop("cache-mode", None)
        self.assertFalse(cache_is_denied(job))

    def test_the_cache_check_fails_when_a_shared_action_uses_the_cache(self):
        job = copy.deepcopy(self.jobs["canary"])
        step = next(s for s in job["steps"] if uses(s) in SHARED_ACTIONS)
        step.setdefault("with", {})["actions-cache"] = "read-write"
        self.assertFalse(cache_is_denied(job))

    def test_the_install_step_keeps_uv_sources_on(self):
        # A canary should apply the repo's path and workspace sources. Do not
        # set UV_NO_SOURCES.
        step = next(s for s in self.jobs["canary"]["steps"] if uses(s) == "meridianlabs-ai/actions/install-python-dependencies")
        self.assertNotIn("UV_NO_SOURCES", step.get("env") or {})

    def test_the_git_install_check_runs_after_every_install(self):
        # It lists what the install steps put in the shared action's environment,
        # so it runs after both of them and before Test.
        steps = self.jobs["canary"]["steps"]
        names = [s.get("name") for s in steps]
        check = names.index("No git installs")
        self.assertGreater(check, names.index("Install the newest releases"))
        self.assertGreater(check, names.index("Install the newest releases (own lines)"))
        self.assertLess(check, names.index("Test"))
        install = steps[names.index("Install the newest releases")]
        self.assertEqual(steps[check]["if"], install["if"])
        self.assertEqual(steps[check]["env"]["ENVIRONMENT_DIR"], install["with"]["environment-dir"])
        self.assertIn("env_dir=${ENVIRONMENT_DIR:-.venv}", steps[check]["run"])
        self.assertIn('uv pip freeze --python "$env_dir"', steps[check]["run"])

    def test_the_canary_job_carries_the_warning_comment(self):
        self.assertTrue(has_warning_comment(raw("canary.yml")))

    def test_the_warning_check_fails_without_the_comment(self):
        no_comments = "\n".join(l for l in raw("canary.yml").splitlines() if not l.lstrip().startswith("#"))
        self.assertFalse(has_warning_comment(no_comments))

    def test_the_warning_check_fails_when_the_comment_leaves_the_canary_job(self):
        # The same warning above another job doesn't count.
        lines = raw("canary.yml").splitlines()
        canary = lines.index("  canary:")
        start = canary
        while lines[start - 1].lstrip().startswith("#"):
            start -= 1
        warning = lines[start:canary]
        moved = lines[:start] + lines[canary:]
        notify = moved.index("  notify:")
        moved = moved[:notify] + warning + moved[notify:]
        self.assertFalse(has_warning_comment("\n".join(moved)))

    def test_canary_jobs_hand_nothing_to_other_jobs(self):
        self.assertNotIn("outputs", self.jobs["canary"])
        for step in self.jobs["canary"]["steps"]:
            self.assertNotIn(uses(step), {"actions/upload-artifact", "actions/cache/save"})

    def test_the_test_step_writes_a_junit_report(self):
        test = next(s for s in self.jobs["canary"]["steps"] if s.get("name") == "Test")
        env = test.get("env") or {}
        self.assertIn("--junitxml=", env.get("PYTEST_ADDOPTS", ""))
        self.assertIn("CANARY_JUNIT_NAME", env)

    def test_the_failed_tests_step_reads_the_reports_safely(self):
        # Right after Test, an inline script with no secrets, no action and no artifact.
        names = [s.get("name") for s in self.jobs["canary"]["steps"]]
        self.assertEqual(names.index("Failed tests"), names.index("Test") + 1)
        failed = next(s for s in self.jobs["canary"]["steps"] if s.get("name") == "Failed tests")
        self.assertEqual(failed["if"], "${{ !cancelled() }}")
        self.assertEqual(uses(failed), "")  # no `uses:`; the script runs inline
        self.assertFalse(SECRETS.search(text(failed)))
        self.assertNotIn("artifact", text(failed))
        self.assertIn("python3 -I", failed["run"])  # isolated: the checkout is untrusted

    def test_checkouts_keep_no_credentials(self):
        for name, job in self.jobs.items():
            for step in job["steps"]:
                if uses(step) == "actions/checkout":
                    with self.subTest(job=name):
                        self.assertIs((step.get("with") or {}).get("persist-credentials"), False)

    def test_runners_are_github_hosted(self):
        for name, job in self.jobs.items():
            with self.subTest(job=name):
                runs_on = str(job["runs-on"])
                self.assertNotIn("self-hosted", runs_on)

    def test_notify_holds_the_secrets_and_runs_only_this_repository(self):
        notify = self.jobs["notify"]
        self.assertEqual(notify["environment"], "slack")
        self.assertEqual(notify["permissions"], {"actions": "read", "contents": "read"})
        # Only on schedules and the explicit manual inputs, never a PR run.
        condition = notify["if"]
        self.assertIn("github.event_name == 'schedule'", condition)
        self.assertNotIn("pull_request", condition)
        for step in notify["steps"]:
            if uses(step) == "actions/checkout":
                self.assertNotIn("repository", step.get("with") or {})
            # No third-party actions other than checking out this repository.
            self.assertIn(uses(step), {"", "actions/checkout"})
            self.assertNotIn("artifact", text(step))


class SecretsWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workflow = load("secrets.yml")
        cls.jobs = cls.workflow["jobs"]
        # `yq` keeps `on` a string; PyYAML reads it as the boolean True.
        cls.on = cls.workflow.get("on", cls.workflow.get(True))

    def test_one_job_named_no_secrets(self):
        self.assertEqual(set(self.jobs), {"no-secrets"})

    def test_no_top_level_permissions(self):
        self.assertEqual(self.workflow["permissions"], {})

    def test_the_only_secrets_reference_is_the_check(self):
        # The workflow's own `name` is the word `secrets`, so skip it here.
        top = {k: v for k, v in self.workflow.items() if k not in ("jobs", "name")}
        self.assertFalse(SECRETS.search(text(top)))
        assert_the_no_secrets_check(self, self.jobs["no-secrets"])

    def test_it_is_the_same_check_as_in_the_canary_workflow(self):
        self.assertEqual(self.jobs["no-secrets"], {k: v for k, v in load("canary.yml")["jobs"]["secrets-gate"].items() if k not in CANARY_GATE_ONLY})

    def test_it_runs_on_every_schedule_push_and_pull_request(self):
        self.assertIn("schedule", self.on)
        self.assertEqual(self.on["push"], {"branches": ["main"]})
        self.assertIn("workflow_dispatch", self.on)
        # A required check must report on every PR, so no `paths` filter.
        self.assertIn("pull_request", self.on)
        self.assertNotIn("paths", self.on["pull_request"] or {})


class AllWorkflows(unittest.TestCase):
    def test_no_workflow_dumps_the_secrets_context(self):
        # Comments too: GitHub holds the run when the file's text contains it.
        files = workflow_files()
        self.assertIn("secrets.yml", files)
        for name in files:
            with self.subTest(workflow=name):
                self.assertFalse(TOJSON_SECRETS.search(raw(name)))

    def test_the_dump_pattern_matches_every_spelling(self):
        for spelling in ("toJSON(secrets)", "tojson(secrets)", "TOJSON( secrets )", "${{ toJson(secrets) }}"):
            with self.subTest(spelling=spelling):
                self.assertTrue(TOJSON_SECRETS.search(spelling))
        self.assertFalse(TOJSON_SECRETS.search("toJSON(secrets.X)"))


class TestWorkflow(unittest.TestCase):
    def test_unit_tests_hold_no_secrets(self):
        workflow = load("test.yml")
        self.assertFalse(SECRETS.search(text(workflow)))
        self.assertEqual(workflow["permissions"], {"contents": "read"})


if __name__ == "__main__":
    unittest.main()
