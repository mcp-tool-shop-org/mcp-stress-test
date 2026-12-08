# mcp-stress-test: how it works

Mapped at 2026-12-08 from commit d047d72 by Atlas 1.28.0.

## What this is

7 parts, mostly Python (80 files), CSS (2), TypeScript (2), Astro (1) and JavaScript (1). Work enters through 6 doors; CI and Publish each reach 3 parts, and CI is followed because a pull request goes through it. It publishes to PyPI and a container image. It deploys a site to GitHub Pages. People run mcp-stress.

## What changed since 2026-12-05 (4d0d10a)

- fuzz now imports src.
- CI's push trigger now also names `fuzz/**` and `uv.lock`.
- CI now also checks fuzz/.
- CI no longer runs src/mcp_stress_test/cli/__init__.py.
- And 5 more changes to doors.
- pyproject.toml is now read by .github/workflows/publish.yml.
- fuzz is a new part, drawn from `fuzz/**`.
- 8 files added and 19 changed content, across 5 parts.

## What comes in

1. **CI.** On a pull request to main; on a push to main touching 11 paths; or by hand. Runs tests/; checks fuzz/ and src/.
2. **Publish.** When a tag matching `v*` is pushed; or by hand. Runs src/mcp_stress_test/cli/__init__.py and tests/; checks src/mcp_stress_test/. On a run by hand with publish_docker true, it also packs LICENSE, README.md, pyproject.toml and 66 more into an image.
3. **Deploy site to GitHub Pages.** On a pull request to main touching 2 paths; on a push to main touching 2 paths; or by hand. Runs site/astro.config.mjs and site/src/.
4. **CodeQL.** On a pull request to main; on a push to main except when only **/*.md or LICENSE change; on a schedule (`0 6 * * 1`), Monday at 06:00 UTC; or by hand. Runs no file this map can see.
5. **OpenSSF Scorecard.** On a `branch_protection_rule` event; on a schedule (`19 10 * * 4`), Thursday at 10:19 UTC; or by hand. Runs no file this map can see.
6. **mcp-stress** (a command people run). Runs src/mcp_stress_test/cli/__init__.py.

## What happens through CI

1. The workflow runs tests/ in tests; it checks fuzz/ in fuzz and src/ in src.
2. It uploads coverage to Codecov.

## Who reads the results

CI writes nothing this map can see.

## The other doors

**Publish** runs src/mcp_stress_test/cli/__init__.py and tests/, checks src/mcp_stress_test/, packs LICENSE, README.md, pyproject.toml and 66 more into an image (on a run by hand, only with publish_docker true), creates a GitHub release on a tag push, publishes a container image (on a run by hand, only with publish_docker true), and publishes to PyPI (on a run by hand, only with publish_pypi true).

**Deploy site to GitHub Pages** runs site/astro.config.mjs and site/src/, and deploys the site on a push to main.

**CodeQL** runs no file this map can see and scans code with CodeQL.

**OpenSSF Scorecard** runs no file this map can see and uploads a SARIF report to code scanning.

**mcp-stress** (a command people run) runs src/mcp_stress_test/cli/__init__.py.

## What breaks what

- **src** is imported by 1 part (fuzz), and by 1 more only from tests; it sits on the path of 3 doors.
- **tests** is imported by no other part and sits on the path of 2 doors.

## What tends to change together

No two source files changed together often enough to name.

Window: 180 days; a pair counts from 3 shared commits, since 0 source files reach 10 revisions; the floor rises to 10 when 25 do.

## What no test touches

- **site** is imported by no test.

## Written but never read

No place this map can see is written, so none goes unread.

## Helpers that look duplicated

No two parts export a helper that looks alike.

## Generated, never hand-edited

Nothing in this repository writes to a tracked place this map can see.

## Hand-authored

People write .github/, docs/ and the repository root; 3 writes with paths built at run time may land here.

## Where to start

src/mcp_stress_test/cli/__init__.py → src/mcp_stress_test/cli/main.py → src/mcp_stress_test/__init__.py → src/mcp_stress_test/models.py

Read those in order to follow one run of mcp-stress end to end. This path follows mcp-stress (a command people run) from its entry, since CI runs only tests and checks.

## What this map cannot see

- 3 imports could not be resolved: `tests/test_fuzz_corpus.py` imports a path built at run time; `tests/test_operator_contract.py` imports a path built at run time, twice.
- 3 writes and 7 reads use paths built at run time and are not named here.
- 12 writes and 23 reads go to a path their caller passes, not to this repository.
- Statistics confidence is low: fewer than 25 source files reach 10 revisions in the window.

Regenerate with `npx --yes @dogfood-lab/atlas map`.
