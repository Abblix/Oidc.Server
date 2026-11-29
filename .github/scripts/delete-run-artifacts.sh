#!/usr/bin/env bash
# Deletes the artifacts of the current workflow run that carry data from one job to the next, once every job
# reading them has run: "name <name>" matches one name exactly, "prefix <prefix>" every name starting with it.
# Fails when none matches on the run's first attempt, since a name that drifted from its upload would otherwise leave
# the artifacts to their retention with the job green, and fails when the listing still holds any after the deletes.
#
# Reads GITHUB_REPOSITORY and GITHUB_RUN_ID from the runner and GH_TOKEN, which needs actions: write.
set -euo pipefail

if [[ "$#" -ne 2 || ( "$1" != name && "$1" != prefix ) ]]; then
  echo "usage: delete-run-artifacts.sh name <name> | prefix <prefix>" >&2
  exit 2
fi

mode=$1
export MATCH=$2
if [[ ! "$MATCH" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "'$MATCH' is not an artifact name: letters, digits, '.', '_' and '-' only." >&2
  exit 2
fi

artifacts="repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts"

list_ids() {
  if [[ "$mode" == name ]]; then
    gh api --paginate "$artifacts?name=$MATCH&per_page=100" --jq '.artifacts[].id'
  else
    gh api --paginate "$artifacts?per_page=100" --jq '.artifacts[] | select(.name | startswith(env.MATCH)) | .id'
  fi
}

ids=$(list_ids)
# A re-run attempt can follow an attempt that already deleted them, so an empty listing is a drift only on the first.
if [[ -z "$ids" && "${GITHUB_RUN_ATTEMPT:-1}" -gt 1 ]]; then
  echo "::notice title=Artifact cleanup::No artifact matching $mode '$MATCH' is listed on this re-run attempt; an earlier attempt may have deleted it."
  exit 0
fi
if [[ -z "$ids" ]]; then
  echo "::error title=Artifact cleanup::This run has no artifact matching $mode '$MATCH'. The name here must be the one its upload step writes; correct whichever of the two changed."
  exit 1
fi

count=0
for id in $ids; do
  gh api -X DELETE "repos/$GITHUB_REPOSITORY/actions/artifacts/$id" --silent
  count=$((count + 1))
done

# The 204 of each delete is not taken as proof: the run's listing is read again.
left=$(list_ids)
if [[ -n "$left" ]]; then
  echo "::error title=Artifact cleanup::Artifacts matching $mode '$MATCH' are still listed after the deletes (ids: $(echo "$left" | tr '\n' ' ')). Re-run this job; retention-days of the upload removes them otherwise."
  exit 1
fi

echo "Deleted $count artifact(s) matching $mode '$MATCH'."
