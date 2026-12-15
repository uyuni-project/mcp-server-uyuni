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

# 1. Validate version format: MAJOR.MINOR.PATCH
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

# 4. Verify current branch is release-MAJOR.MINOR.PATCH
CURRENT_BRANCH=$(git rev-parse --abbrev-ref HEAD)
EXPECTED_BRANCH="release-$VERSION"
if [ "$CURRENT_BRANCH" != "$EXPECTED_BRANCH" ]; then
    echo "Error: Current branch is '$CURRENT_BRANCH'. Expected '$EXPECTED_BRANCH'." >&2
    exit 1
fi

# 5. Fetch latest remote references and tags
echo "Fetching latest references and tags from remote '$REMOTE'..."
git fetch "$REMOTE" --tags

# 6. Verify release branch exists on the specified remote
REMOTE_SHA=$(git ls-remote "$REMOTE" "refs/heads/$EXPECTED_BRANCH" | awk -v ref="refs/heads/$EXPECTED_BRANCH" '$2 == ref {print $1}')
if [ -z "$REMOTE_SHA" ]; then
    echo "Error: Branch '$EXPECTED_BRANCH' does not exist on remote '$REMOTE'." >&2
    exit 1
fi

# 7. Verify local and remote release branches point to the same commit
LOCAL_SHA=$(git rev-parse HEAD)
if [ "$LOCAL_SHA" != "$REMOTE_SHA" ]; then
    echo "Error: Local branch '$EXPECTED_BRANCH' ($LOCAL_SHA) does not match remote commit ($REMOTE_SHA)." >&2
    echo "Please push or pull changes so that local and remote branches are in sync." >&2
    exit 1
fi

# 8. Verify release tag does not already exist locally or remotely
if git rev-parse --verify --quiet "refs/tags/v$VERSION" >/dev/null 2>&1; then
    echo "Error: Tag 'v$VERSION' already exists locally." >&2
    exit 1
fi

REMOTE_TAG_EXISTS=$(git ls-remote --tags "$REMOTE" "refs/tags/v$VERSION" | awk -v ref="refs/tags/v$VERSION" '$2 == ref {print $1}')
if [ -n "$REMOTE_TAG_EXISTS" ]; then
    echo "Error: Tag 'v$VERSION' already exists on remote '$REMOTE'." >&2
    exit 1
fi

# 9. Verify release version in relevant project files matches requested version
if [ -f "$REPO_ROOT/pyproject.toml" ]; then
    if ! grep -q "^version = \"$VERSION\"" "$REPO_ROOT/pyproject.toml"; then
        echo "Error: Version in pyproject.toml does not match '$VERSION'." >&2
        exit 1
    fi
fi

SPEC_FILE="$REPO_ROOT/release/packages/mlm/python-mcp-server-mlm/python-mcp-server-mlm.spec"
if [ -f "$SPEC_FILE" ]; then
    if ! grep -q "%global p_version $VERSION" "$SPEC_FILE"; then
        echo "Error: Version in $SPEC_FILE does not match '$VERSION'." >&2
        exit 1
    fi
fi

# --- Publish the Release ---

echo "Creating annotated tag 'v$VERSION' on commit $LOCAL_SHA..."
git tag -a "v$VERSION" -m "Release v$VERSION"

echo "Pushing tag 'v$VERSION' to remote '$REMOTE'..."
git push "$REMOTE" "refs/tags/v$VERSION"

cat <<EOF

============================================================
RELEASE TAG PUBLISHED
============================================================

Release: $VERSION
Tag: v$VERSION
Remote: $REMOTE
Commit: $LOCAL_SHA

The tag has been pushed successfully.
The existing Docker Publish GitHub Action should now build
and publish the release container.

Remaining manual steps:

1. Merge the release PR using a MERGE COMMIT.
   Do not use squash merge or rebase merge.
2. Verify that the container build and publication succeed.
3. Run the tests against the published container.
4. Write the release announcement.
5. Announce the release.
============================================================
EOF