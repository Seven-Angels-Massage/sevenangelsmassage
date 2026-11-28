#!/usr/bin/env bash
# Netlify: exit 0 skips the build; exit 1 continues normal website deployment.
# This checks Git changes only. It never runs the DNS controller or calls an API.
set -u

cached_ref="${CACHED_COMMIT_REF:-}"
current_ref="${COMMIT_REF:-}"

# Netlify uses equal refs for builds without cache. Allow those explicit rebuilds
# and any case where we cannot reliably compare against an earlier build.
if [[ -z "$cached_ref" || -z "$current_ref" || "$cached_ref" == "$current_ref" ]]; then
  echo "Netlify build continues: no distinct cached commit to compare."
  exit 1
fi

repo_root=$(git rev-parse --show-toplevel 2>/dev/null) || exit 1
cd "$repo_root" || exit 1

if ! git rev-parse --verify --quiet --end-of-options "${cached_ref}^{commit}" >/dev/null 2>&1 ||
   ! git rev-parse --verify --quiet --end-of-options "${current_ref}^{commit}" >/dev/null 2>&1; then
  echo "Netlify build continues: comparison history is unavailable."
  exit 1
fi

# Check the entire range since Netlify's cached build, not just the last commit.
# Disable rename detection so moving a file into the website always counts.
if git diff --quiet --no-ext-diff --no-renames "$cached_ref" "$current_ref" -- . \
    ':(top,exclude)ops/apex-aaaa' \
    ':(top,exclude,literal).github/workflows/apex-aaaa.yml' \
    ':(top,exclude,literal).github/workflows/apex-aaaa-checks.yml'; then
  echo "Skipping Netlify build: only GitHub apex AAAA controller files changed."
  exit 0
fi

echo "Netlify build continues: website/configuration changed or comparison failed."
exit 1
