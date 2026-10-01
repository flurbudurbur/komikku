#!/usr/bin/env bash
# Generate the release-body changelog from conventional commits.
#
# Why this exists: the old changelog step asked the releases API for "the latest
# release" and then counted commits back from HEAD to recover its SHA. In this repo
# that is unreachable — the published previews (r*) sit on commits that are not
# ancestors of HEAD, so the count bore no relation to the release range and the
# generated notes started mid-history, dropping the whole shiori-sync feature set.
#
# The base is taken from TAGS instead. Resolution order:
#   1. an explicit argument           scripts/fork-changelog.sh v1.14.1
#   2. $CHANGELOG_BASE (CI feeds vars.CHANGELOG_BASE here — the bootstrap escape)
#   3. the newest fork release tag (a v* tag that is not purely numeric), other than
#      the ref being released
#   4. failing that, the newest v* tag other than the ref being released
#   5. otherwise error, rather than silently generating a changelog for all history
#
# usage: scripts/fork-changelog.sh [<base-ref>] [--other] [--print-base]
#   --other       also list build/ci/chore/test/docs/style commits (not user-facing,
#                 so omitted by default)
#   --print-base  print the resolved base and exit; the workflow uses this so the
#                 release's compare link and its commit range cannot disagree
set -euo pipefail

other=0
print_base=0
base=""
for arg in "$@"; do
    case "$arg" in
        --other) other=1 ;;
        --print-base) print_base=1 ;;
        *) base="$arg" ;;
    esac
done

current="${GITHUB_REF_NAME:-}"

# Newest tag matching <refpattern>, skipping the ref being released. Ordered by
# creation date rather than by version: git's version sort ranks "v1.14.1s" above
# "v1.14.1s2" (an extra component does not count as newer), so it would pick the
# older release as the base once two fork tags exist. With --fork, only tags that
# are not purely numeric count — upstream's are always v<major>.<minor>.<patch>, so
# anything else (v1.14.1s, v1.14.1s2, …) is ours. Matching on "not purely numeric"
# rather than on the marker letter keeps working if the marker ever changes.
newest_tag() {
    local pattern="$1" fork="${2:-}" tag
    while read -r tag; do
        [ -n "$tag" ] || continue
        [ "$tag" = "$current" ] && continue
        [ -n "$fork" ] && [[ "$tag" =~ ^v[0-9]+(\.[0-9]+)*$ ]] && continue
        printf '%s' "$tag"
        return 0
    done < <(git for-each-ref --format='%(refname:short)' --sort=-creatordate "refs/tags/$pattern")
    return 1
}

if [ -z "$base" ] && [ -n "${CHANGELOG_BASE:-}" ]; then
    base="$CHANGELOG_BASE"
fi
if [ -z "$base" ]; then
    base="$(newest_tag 'v[0-9]*' fork || newest_tag 'v[0-9]*' || true)"
fi
if [ -z "$base" ]; then
    echo "fork-changelog: no base ref found." >&2
    echo "  There is no fork release tag, other than '$current', to diff against, and no" >&2
    echo "  CHANGELOG_BASE was given. Pass one explicitly, or set the repo variable" >&2
    echo "  CHANGELOG_BASE to the commit the fork diverged from, or to a tag." >&2
    exit 1
fi

if ! git rev-parse --verify --quiet "$base^{commit}" >/dev/null; then
    echo "fork-changelog: base '$base' does not resolve to a commit" >&2
    exit 1
fi

if [ "$print_base" -eq 1 ]; then
    printf '%s\n' "$base"
    exit 0
fi

range="$base..HEAD"
total=$(git rev-list --count "$range")

new_lines=""
improve_lines=""
fix_lines=""
other_lines=""

while IFS=$'\x1f' read -r sha subject author; do
    [ -n "$sha" ] || continue

    scope=""
    type=""
    text="$subject"

    # type(scope)!: subject  |  type: subject  |  free-form subject
    if [[ "$subject" =~ ^([a-zA-Z]+)(\(([^\)]*)\))?!?:[[:space:]]+(.*)$ ]]; then
        type="$(printf '%s' "${BASH_REMATCH[1]}" | tr '[:upper:]' '[:lower:]')"
        scope="${BASH_REMATCH[3]}"
        text="${BASH_REMATCH[4]}"
    fi

    if [ -n "$scope" ]; then
        line="- **$scope**: $text (@$author)"
    else
        line="- $text (@$author)"
    fi

    # Infrastructure work is not user-facing however it is typed: a fork's release
    # notes otherwise fill up with `fix(ci):` entries and bury the real fixes.
    if [ -n "$scope" ] && [[ "$scope" =~ ^(ci|build|devenv|gradle|deps|tests|test|docs|release)$ ]]; then
        type="infra"
    fi

    case "$type" in
        feat) new_lines+="$line"$'\n' ;;
        fix) fix_lines+="$line"$'\n' ;;
        perf|improve|optimization|refactor) improve_lines+="$line"$'\n' ;;
        *) other_lines+="$line"$'\n' ;;
    esac
done < <(git log --no-merges --reverse --format='%h%x1f%s%x1f%an' "$range")

emit() {
    local title="$1" body="$2"
    [ -n "$body" ] || return 0
    printf '##### %s\n%s\n' "$title" "$body"
}

emit "New" "$new_lines"
emit "Improve" "$improve_lines"
emit "Fix" "$fix_lines"
if [ "$other" -eq 1 ]; then
    emit "Other" "$other_lines"
elif [ -z "$new_lines$improve_lines$fix_lines" ]; then
    printf 'No user-facing changes in this release.\n'
fi

printf '\n<!-- %s..HEAD: %s commits -->\n' "$base" "$total" >&2
