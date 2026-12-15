#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# --- Preflight Checks ---

if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <remote> <version>" >&2
    echo "Example: $0 upstream 0.6.4" >&2
    exit 1
fi

REMOTE="$1"
VERSION="$2"

# 1. Verify version format: MAJOR.MINOR.PATCH
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Error: Version '$VERSION' must follow MAJOR.MINOR.PATCH format (e.g., 0.6.4) without 'v' prefix or prerelease suffix." >&2
    exit 1
fi

# 2. Verify specified Git remote exists
if ! git remote get-url "$REMOTE" >/dev/null 2>&1; then
    echo "Error: Git remote '$REMOTE' does not exist." >&2
    exit 1
fi

# 3. Verify Git working tree is clean
if [ -n "$(git status --porcelain)" ]; then
    echo "Error: Git working tree is not clean. Please commit, stash, or discard any changes before proceeding." >&2
    exit 1
fi

# 4. Verify required commands are available
for cmd in git gh uv; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Error: Required command '$cmd' is not installed or not in PATH." >&2
        exit 1
    fi
done

# 5. Verify GitHub CLI authentication
if ! gh auth status >/dev/null 2>&1; then
    echo "Error: GitHub CLI (gh) is not authenticated. Please run 'gh auth login' or configure GH_TOKEN." >&2
    exit 1
fi

# 6. Verify required release scripts exist
for script in release/bump_version.py release/pydeps.py release/update_readme.py release/generate_changelog.sh release/run_release_tests.py; do
    if [ ! -f "$REPO_ROOT/$script" ]; then
        echo "Error: Required script '$script' was not found in $REPO_ROOT." >&2
        exit 1
    fi
done

# 7. Fetch latest remote references and tags
echo "Fetching latest references and tags from remote '$REMOTE'..."
git fetch "$REMOTE" --tags

# 8. Verify tag vMAJOR.MINOR.PATCH does not exist locally or on remote
if git rev-parse --verify --quiet "refs/tags/v$VERSION" >/dev/null 2>&1; then
    echo "Error: Tag 'v$VERSION' already exists locally." >&2
    exit 1
fi

REMOTE_TAG_EXISTS=$(git ls-remote --tags "$REMOTE" "refs/tags/v$VERSION" | awk -v ref="refs/tags/v$VERSION" '$2 == ref {print $1}')
if [ -n "$REMOTE_TAG_EXISTS" ]; then
    echo "Error: Tag 'v$VERSION' already exists on remote '$REMOTE'." >&2
    exit 1
fi

# 9. Verify branch release-MAJOR.MINOR.PATCH does not exist locally or on remote
if git rev-parse --verify --quiet "refs/heads/release-$VERSION" >/dev/null 2>&1; then
    echo "Error: Branch 'release-$VERSION' already exists locally." >&2
    exit 1
fi

REMOTE_BRANCH_EXISTS=$(git ls-remote --heads "$REMOTE" "refs/heads/release-$VERSION" | awk -v ref="refs/heads/release-$VERSION" '$2 == ref {print $1}')
if [ -n "$REMOTE_BRANCH_EXISTS" ]; then
    echo "Error: Branch 'release-$VERSION' already exists on remote '$REMOTE'." >&2
    exit 1
fi

# --- Prepare the Release ---

# 1. Create release branch from remote's main
echo "Creating release branch 'release-$VERSION' from '$REMOTE/main'..."
git fetch "$REMOTE" main
git checkout -b "release-$VERSION" "$REMOTE/main"

# 2. Execute release/bump_version.py
echo "Bumping version to $VERSION in pyproject.toml, uv.lock, and RPM spec..."
uv run "$REPO_ROOT/release/bump_version.py" "$VERSION"

echo "Updating RPM spec dependencies with release/pydeps.py..."
SPEC_PATH="$REPO_ROOT/release/packages/mlm/python-mcp-server-mlm/python-mcp-server-mlm.spec"
uv run "$REPO_ROOT/release/pydeps.py" "$SPEC_PATH"

# 3. Execute release/update_readme.py
echo "Updating tool list in README.md..."
uv run "$REPO_ROOT/release/update_readme.py"

# 4. Execute release/generate_changelog.sh
echo "Executing changelog generation..."
CHANGELOG_OUTPUT=$("$REPO_ROOT/release/generate_changelog.sh" "$REMOTE" "$VERSION" 2>&1 || true)
echo "$CHANGELOG_OUTPUT"
if [[ "$CHANGELOG_OUTPUT" =~ "TODO" ]]; then
    CHANGELOG_STATUS="Pending manual generation (placeholder script executed)"
else
    CHANGELOG_STATUS="Generated"
fi

# 5. Run uv lock --check
echo "Verifying uv.lock consistency..."
uv lock --check

# 6. Commit the generated changes
if [ -n "$(git status --porcelain)" ]; then
    echo "Committing release preparation changes..."
    git add -A
    git commit -m "chore(release): prepare release v$VERSION"
else
    echo "Notice: No changes detected to commit."
fi

# 7. Push the release branch to the specified remote
echo "Pushing branch 'release-$VERSION' to remote '$REMOTE'..."
git push "$REMOTE" "release-$VERSION"

# 8. Create draft pull request targeting main using GitHub CLI (gh)
echo "Creating draft pull request on GitHub..."
REMOTE_URL=$(git remote get-url "$REMOTE")
REPO_TARGET=""
if [[ "$REMOTE_URL" =~ github\.com[:/]([a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+?)(\.git)?$ ]]; then
    REPO_TARGET="${BASH_REMATCH[1]}"
else
    REPO_TARGET="$REMOTE_URL"
fi

PR_URL=$(gh pr create \
    --repo "$REPO_TARGET" \
    --draft \
    --base main \
    --head "release-$VERSION" \
    --title "Release v$VERSION" \
    --body "Release preparation for v$VERSION.

Please review the changes and test results before approving.")

# 9. Execute release/run_release_tests.py against the release branch
echo "Executing release tests..."
set +e
TEST_OUTPUT=$(uv run "$REPO_ROOT/release/run_release_tests.py" "$VERSION" 2>&1)
TEST_EXIT_CODE=$?
set -e

echo "$TEST_OUTPUT"

if [ "$TEST_EXIT_CODE" -eq 126 ] || [ "$TEST_EXIT_CODE" -eq 127 ]; then
    echo "Error: Failed to execute release/run_release_tests.py (exit code $TEST_EXIT_CODE)." >&2
    exit "$TEST_EXIT_CODE"
fi

TEST_MANUAL_NOTE="None"
if [[ "$TEST_OUTPUT" =~ "TODO" ]]; then
    TEST_RESULTS_SUMMARY="Pending manual execution (placeholder script executed)"
    TEST_MANUAL_NOTE="Run Jenkins tests and record results manually"
elif [ "$TEST_EXIT_CODE" -eq 0 ]; then
    TEST_RESULTS_SUMMARY="PASSED"
else
    TEST_RESULTS_SUMMARY="FAILED (exit code $TEST_EXIT_CODE)"
fi

# 10. Ensure test results recorded in release branch are committed and pushed
if [ -n "$(git status --porcelain)" ]; then
    echo "Committing test artifacts..."
    git add -A
    git commit -m "test(release): record release test results for v$VERSION"
    git push "$REMOTE" "release-$VERSION"
fi

TESTED_COMMIT=$(git rev-parse HEAD)

cat <<EOF

============================================================
DECISION POINT
============================================================

Release: $VERSION
Branch: release-$VERSION
Commit: $TESTED_COMMIT
Pull request: $PR_URL
Test results: $TEST_RESULTS_SUMMARY

Pending manual steps:
- Changelog: $CHANGELOG_STATUS
- Tests: $TEST_MANUAL_NOTE

Review the pull request, test results and open issues.
Decide whether the release is good enough to publish.

If you approve the release, execute:

    ./release/do_release.sh $REMOTE $VERSION

No release tag has been created or published.
============================================================
EOF