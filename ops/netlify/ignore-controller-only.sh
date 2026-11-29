#!/usr/bin/env bash
# Netlify exit 0 skips; exit 1 continues. Preserve legitimate website previews.
set -u
context="${CONTEXT:-}"
branch="${BRANCH:-}"
head="${HEAD:-}"
# Reserve dns/* for infrastructure only, including when Netlify reports PR head separately.
if [[ "$context" != "production" && ( "$branch" == dns/* || "$head" == dns/* ) ]]; then
  echo "Skipping Netlify build: DNS infrastructure branch."
  exit 0
fi
cached_ref="${CACHED_COMMIT_REF:-}"
current_ref="${COMMIT_REF:-}"
# Keep first builds, legitimate uncached previews and explicit rebuilds available.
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
# Current Netlify site inputs. Extend this list if the site gains new build inputs.
if git diff --quiet --no-ext-diff --no-renames "$cached_ref" "$current_ref" -- public/ netlify/ netlify.toml; then
  echo "Skipping Netlify build: no website input changed."
  exit 0
fi
echo "Netlify build continues: website input changed or comparison failed."
exit 1
