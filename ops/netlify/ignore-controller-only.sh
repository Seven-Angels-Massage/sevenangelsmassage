#!/usr/bin/env bash
# Netlify exit 0 skips; exit 1 continues. Only main production may deploy.
set -u
if [[ "${CONTEXT:-}" != "production" || "${BRANCH:-}" != "main" ]]; then
  echo "Skipping Netlify build: only main production deployments are allowed."
  exit 0
fi
cached_ref="${CACHED_COMMIT_REF:-}"
current_ref="${COMMIT_REF:-}"
# Preserve initial production deploys and explicit rebuilds without a usable baseline.
if [[ -z "$cached_ref" || -z "$current_ref" || "$cached_ref" == "$current_ref" ]]; then
  echo "Netlify production build continues: no distinct cached commit to compare."
  exit 1
fi
repo_root=$(git rev-parse --show-toplevel 2>/dev/null) || exit 1
cd "$repo_root" || exit 1
if ! git rev-parse --verify --quiet --end-of-options "${cached_ref}^{commit}" >/dev/null 2>&1 ||
   ! git rev-parse --verify --quiet --end-of-options "${current_ref}^{commit}" >/dev/null 2>&1; then
  echo "Netlify production build continues: comparison history is unavailable."
  exit 1
fi
# Current static site's only Netlify build inputs: publish directory, Netlify
# function/config directory, and root Netlify configuration. Update this list
# deliberately if the website later gains new build inputs.
if git diff --quiet --no-ext-diff --no-renames "$cached_ref" "$current_ref" -- public/ netlify/ netlify.toml; then
  echo "Skipping Netlify build: no production website input changed."
  exit 0
fi
echo "Netlify production build continues: website input changed or comparison failed."
exit 1
