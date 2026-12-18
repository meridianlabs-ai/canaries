# canaries

Scheduled tests that run [Meridian Labs](https://meridianlabs.ai) and [Inspect](https://inspect.aisi.org.uk) projects against the **newest releases of their dependencies**. When an upstream release breaks one of them, we find out within hours, before it reaches a contributor's pull request or a user.

## Why a separate repository

Our project repositories install dependencies only from their lockfiles, pinned to reviewed versions and refreshed through reviewed updates. That keeps their CI reproducible and limits what a compromised package could reach. But it also means they wouldn't notice an upstream break until the next lockfile update.

The canaries do the opposite: each run installs the latest of every dependency our users resolve themselves, with no lockfile and no waiting period for new releases. Those are exactly the runs where a malicious new release would execute, so they live here, isolated from everything else:

- **No secrets.** Canary jobs have no credentials. The only secrets in this repository are the Slack credentials for our alert channel, available only to the job that sends alerts. That job checks out only this repository, without credentials, and runs [`scripts/notify.py`](scripts/notify.py), which uses only the Python standard library: no third-party code. It reads the canary results and logs, and treats log text as untrusted. Job names, by contrast, are trusted repository metadata: GitHub sets them from the matrix the planner builds out of this repository's canary files, canary jobs can't rename them, and alerts go out only for scheduled runs of `main` and manual runs, never for pull requests. [`secrets.yml`](.github/workflows/secrets.yml) fails if an Actions secret other than `github_token` reaches a run outside an environment. An organization secret shared with all repositories is one example.
- **Read-only token.** Every job's `GITHUB_TOKEN` is read-only.
- **No caches.** Canary jobs neither restore nor save the Actions cache.
- **Nothing downstream.** No other workflow or repository consumes anything a canary produces.
- **GitHub-hosted runners only.**

Because GitHub keeps caches, secrets and permissions separate per repository, a bad package that lands in a canary run can't reach the projects it tests.

## How it works

[`canaries/`](canaries) has one file per canary. Each names the repository and ref to check out, how to install with the newest dependencies, what to run, and how often (every 2 hours or nightly). [`.github/workflows/canary.yml`](.github/workflows/canary.yml) runs the due entries on a schedule and posts a table of the canaries to Slack when a canary turns red, when the failed tests of a red canary change, and when it recovers, whatever schedule started the run. With the bot token, other runs edit that table, and a count line on it says how many runs in a row have had the same red and green canaries; with only the webhook, other runs post nothing. A nightly canary whose latest scheduled result is red also runs every 2 hours, so a fix shows as recovered within about two hours of landing; once green, it goes back to nightly.

Tests that need secrets or API keys skip themselves here. Those run separately, against each project's lockfile.

A red canary usually means that something upstream changed, not that our code did. Each run logs the exact commit tested and the versions it installed. The break is one of three kinds:

1. **A fresh install breaks.** `pip install <package>` fails, or the package fails at runtime. This is the worst case, because real users hit it.
2. **Tests break.** A test fails because of a new dependency version, a flaky test or a rate limit. Sometimes the failure is an early sign of a real bug, and sometimes it is only noise from the test.
3. **Only static checks break.** pyright, mypy or a similar checker fails on the new dependency versions. The product installs and runs correctly.

We never leave a canary red. A red canary means that someone must act. When the fix is upstream and released soon, we make the canary green with a temporary change in this repository, not with workarounds in each product repository. Each temporary change says why it is there, links the upstream fix, and says when to remove it. [Hold back a dependency temporarily](#hold-back-a-dependency-temporarily) shows how.

## Alerts

After each scheduled run, [`scripts/notify.py`](scripts/notify.py) compares every canary with its result in the most recent earlier scheduled run that ran it (searching back about a month; a canary with no result in that time counts as new, so its first failure shows as turned red). A canary with variants is red if any part is red and green if every part that ran is green. If the planning job fails, so that no canaries ran, each such run posts a plain "planning failed" message instead. If the secrets check fails or times out, the scheduled run posts a plain warning. If the check is cancelled and the notifier runs, it uses the last recorded canary results.

The post is a table of every canary that has a result: its state in this run, or, for a canary that didn't run, its last result. The table has bands of 5 canaries, each a row of names over a row of dots (🔴 red, 🟢 green), in file order. Names drop the `inspect_` prefix, and each links the canary's last run. Above the table, a line counts the canaries and names, in full, the ones that changed in this run: `Canaries: 5 red, 10 green. Turned red: inspect_petri, inspect_ranges.` A run posts a new table when a canary turns red, when the set of failed tests of a red canary changes (a test added or gone), and when a canary recovers; the schedule that started the run makes no difference. Any other run edits the latest table, so that its cells link the newest runs (or posts a new one if it finds none, see the known limit below, or if the edit fails, for example because the table was deleted); the edit updates the counts and keeps the table's changes. Slack does not notify on an edit. Under the line, a count line says how many runs in a row have had the same red and green canaries, and the time of the latest: `Same red/green set for 7 runs, latest 08:01 UTC.` The count goes on only while the set of canaries and their states (red or green) stays the same as in the latest table: a run that edits the table, or posts a new one only because a red canary's failed tests changed or its edit failed, adds one. A canary that turns red, recovers, is added or is removed starts the count again at 1, and so does a `repost_run` post.

With the bot token `CANARY_SLACK_BOT_TOKEN` (secret, `slack` environment) and the channel ID `CANARY_SLACK_CHANNEL_ID` (repository variable), the table is a Slack table block, and each canary that turned red or whose failed tests changed gets a threaded reply under it. The reply names the canary, the repository and commit tested, and links the run. Then, for each failing part (up to six; the rest are counted, with a link to the run), it shows the failed tests and the package versions that changed since that part last passed, escaped, labelled as untrusted, and kept to 12,000 characters. Without both, the line and the table as plain text lines go to the incoming webhook `CANARY_SLACK_WEBHOOK_URL`, with no thread and no count line; the webhook cannot edit a message, so a run with no change posts nothing there. Manual and pull request runs never post; **Run workflow** with `test_slack` sends a test table, and `repost_run` posts the table of an earlier run with every red canary shown as turned red. A `repost_run` of a `test_slack` or `repost_run` dispatch posts nothing, because that run ran no canaries.

Each red part lists its failed tests as `canary-failed:` lines from the pytest JUnit report, and a red part with no test ids counts as a single failure. notify.py keeps its state in its own job log, which the next run reads: each canary's state and a hash of its failed tests, and the ts, run count, set hash and line of the table it posted or edited (`canary-table: <ts> <count> <set hash> <line>`). The set hash is the first 12 hex digits of a sha256 of the table's sorted canary names and states. A line written before the count has no set hash, so the next run's count starts at 1. It writes the state of a canary that turned red or whose failed tests changed only once the table is out. So if the table fails to post, the next run reports those canaries again, a canary that turned red as failures changed (the earlier run's job results already show it red). A recovery in a table that failed to post is not posted again. The previous state comes from the earlier runs' job results; the record only compares a red canary's failed tests. So a recovery shows even without a readable record. If notify.py cannot read the earlier runs, a red canary shows as turned red and none as recovered; if it cannot read a red canary's last record, its failed tests show as changed. Known limit: a run looks for the latest table only in the newest earlier run. After a run that leaves none (a failed post, a bot post that fell back to the webhook, a failed secrets check, a planning failure, or a notify job still running), the next run with no change posts a new table instead of editing the old one, and its count starts again at 1. That post never falls back to the webhook: if the bot post fails, whether Slack refuses it or cannot be reached, the run logs a warning and posts nothing, and the job does not fail. So while bot posts keep failing, runs with no change post nothing. A canary that turns red, whose failed tests change, or that recovers still posts through the webhook.

## What a canary runs

A canary exists to catch breakage from the newest, unlocked versions of its dependencies. It runs every test and static analysis step its repository's CI runs, as far as it can, and nothing more. It adds no test, marker, flag or checker that CI doesn't run: if a canary needs one, add it to the repository's CI first. The one exception is `--junitxml`, which the Test step passes to pytest to write a report of the failed tests: it changes only the report, not which tests run. "As far as it can" means it skips tests that need secrets or API keys (a canary has none), and it may cover fewer Python versions than CI's matrix: each part runs one Python version, the one in its file. Tests marked flaky are not run either.

Slow tests are the one exception to "nothing more". They are tests CI would run if they weren't so slow, so a canary runs a repository's slow tests (with `--runslow` or the repository's equivalent) even when CI skips them for time. Tests that need secrets or API keys still don't run.

Two CI steps are left out: ruff and prettier. They check only our own code's style, so a run against the newest dependencies can show only the tool's own rule or format changes, which is noise, and each repository's CI already enforces them against its locked version.

Repository checks that read only our own files are left out for the same reason: suppression ledgers, config carve-out ledgers, docstring and override checks, pre-commit hooks, and a rebuilt `dist/` compared to the committed one. A new dependency release can't change what they report. Checks of generated files — schemas, generated types — stay in, because their output depends on the installed packages.

JavaScript that we bundle into what we ship is left out as well. The widgets in a wheel and the code in a VSIX carry npm dependencies fixed when we build them, so users never resolve them, and a new npm release reaches users only after a lockfile update and a rebuild in the repository. A canary that needs those dependencies for a check it keeps (inspect_vscode's proxy-routes check and extension tests) installs them from the lockfile, and leaves checks that only exercise them (JavaScript type checks, production builds, lint, packaging) to the repository's CI. What users bring themselves stays in: their Python packages, and tools such as VS Code that update on their own.

When you add or change a canary, compare it with the repository's `.github/workflows`. [`scripts/test_canaries.py`](scripts/test_canaries.py) fails any canary whose test script calls no type checker (mypy, pyright, tsc) or eslint, so the principle can't quietly drift. A canary whose repository has none sets `static-analysis-exempt` to a reason instead.

## Adding a canary

Add a file to `canaries/`, named after the canary:

```yaml
# canaries/inspect_ai.yml
name: inspect_ai            # unique (letters, digits, . _ -); shown in job names and alerts
repo: UKGovernmentBEIS/inspect_ai
ref: main                   # must be main
cadence: 2h                 # 2h or nightly
python: "3.11"
timeout-minutes: 60
install-with:               # newest Python releases; see below
  versions: unlocked
  project-uv-settings: ignore
  extras: dev
test: |                     # every static analysis tool CI runs, plus the tests
  status=0                  # each check runs; the step fails if any did
  echo "::group::pytest"; uv run --no-sync pytest -ra -n logical || status=1; echo "::endgroup::"
  echo "::group::mypy"; uv run --no-sync mypy src tests || status=1; echo "::endgroup::"
  exit $status
```

`install-with` is a mapping that drives the shared [`meridianlabs-ai/actions/install-python-dependencies`](https://github.com/meridianlabs-ai/actions) action, which installs the part's Python packages. Set only the inputs you need; the planner fills every other input with the action's default, and sets `python-version` from the part's `python` and `project-dir` from its checkout directory. A canary sets `versions: unlocked` and `project-uv-settings: ignore`, so the action runs `uv pip install --no-config --exclude-newer false`. `--exclude-newer false` clears the global cooldown. `--no-config` makes uv ignore the uv settings of the repository, including its per-package cooldowns (`[tool.uv.exclude-newer-package]`), its indexes and its `override-dependencies`, so make sure that the install does not need them. You can't set `actions-cache`: a canary never caches, so the workflow step always passes `none`. uv still applies the repository's `[tool.uv.sources]`, so its path and workspace sources install as in its own CI. Canaries test PyPI releases, so nothing may install from git: the planner fails a `git+` URL in `install-with` or `install`, and after the install the canary fails if any package in the Python environment came from git (for example from a git source in `[tool.uv.sources]`), naming each one. Put any other package the canary needs in the same resolution in `also-install-unlocked`.

A part may also set `install`: shell lines that run after the action, for anything that isn't a Python package (JavaScript dependencies, system packages, toolchains). An `install` script never runs uv. [`scripts/test_canaries.py`](scripts/test_canaries.py) fails a part with no `install-with`, one that isn't unlocked with `project-uv-settings: ignore`, and one whose `install` script runs uv, since a uv install there would keep the repository's per-package cooldowns.

Optional fields: `runs-on` (a runner label; default `ubuntu-latest`), `node` (a Node.js version to set up before installing), and `static-analysis-exempt` (a reason string, for a canary whose repository has no type checker or eslint to run; a top-level field, not allowed in a variant). Set environment variables inside `install` or `test` with `export`.

To split a canary into parts that run in parallel, add `variants`: each has a short `label` and may override `python`, `install`, `install-with`, `test`, `runs-on`, `node` or `timeout-minutes`; the rest comes from the top level. Each part is its own job, named `<canary> (<label>)`, but the canary still alerts once: it is red when any part fails, and the alert names the failing parts.

```yaml
variants:
  - label: py311
  - label: py314
    python: "3.14"
```

A pull request runs only the canaries it changes, so a new entry shows its first result on the PR. A change to the workflow or the planner runs every canary; notifier changes run its unit tests instead. To run one canary by hand (all its parts): **Actions → canary → Run workflow**, with `only` set to its name.

## Hold back a dependency temporarily

To hold back a dependency, add a requirement with an upper bound to `also-install-unlocked` in the part's `install-with`. The shared action installs these lines in the same unlocked resolution as the project, so the bound applies to the whole install. Put the comment above the key: a `#` line inside a `|` block goes to uv as a requirement.

```yaml
install-with:
  versions: unlocked
  project-uv-settings: ignore
  extras: dev
  # Temporary hold. <Why the newest release breaks the canary.>
  # <Link to the upstream fix.>
  # Remove when <the fix is released>.
  also-install-unlocked: example-package<2.0
```

Hold back only a package that the canary already installs. A line in `also-install-unlocked` is a requirement, not only a bound: for a package that the canary does not install, the line adds it to the install. Hold back the package only in the canaries that are red. While the hold is in place, the canary does not test newer releases of that package, so remove it as soon as the upstream fix is released.
