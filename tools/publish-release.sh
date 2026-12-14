#!/usr/bin/env bash
set -euo pipefail

inputs=$1
version=$(cat VERSION)
tag="v$version"
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ $(git log -1 --format=%s) == "Release $tag" ]]
[[ $(git rev-parse HEAD) == "$GITHUB_SHA" ]]
revision=2
previous=2c690dff8c4e95cb1d25ebae392f642165ba8eba
reissue=false
if existing=$(git rev-parse -q --verify "refs/tags/$tag^{commit}"); then
    if [[ $tag == v1.3.0 && ( $existing == "$previous" || $existing == "$GITHUB_SHA" ) ]]; then
        reissue=true
    elif [[ $existing != "$GITHUB_SHA" ]]; then
        echo "Tag $tag already points to $existing" >&2
        exit 1
    fi
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/assets" "$work/download"
base="kaspersky-vm-metrics-$version-linux-amd64"
archive="$base.tar.gz"
artifacts=("$archive" "kaspersky-vm-metrics_${version}-${revision}_amd64.deb" "kaspersky-vm-metrics-${version}-${revision}.x86_64.rpm")
for file in "${artifacts[@]}"; do
    cp "$inputs/linux-amd64/dist/$file" "$work/assets/"
done
[[ $(tar -xzOf "$work/assets/$archive" "$base/VERSION") == "$version" ]]
(cd "$work/assets" && sha256sum "${artifacts[@]}" > SHA256SUMS)
cp "docs/releases/$version.md" "$work/notes.md"
printf '\n[Протокол проверки и сборки](%s/%s/actions/runs/%s)\n' \
    "$GITHUB_SERVER_URL" "$GITHUB_REPOSITORY" "$GITHUB_RUN_ID" >> "$work/notes.md"

if [[ $reissue == true ]]; then
    api="repos/$GITHUB_REPOSITORY"
    [[ $(gh api "$api/git/ref/heads/main" --jq .object.sha) == "$GITHUB_SHA" ]]
    [[ $(gh api "$api/releases/tags/$tag" --jq 'select(.immutable == false) | .id') == 476394659 ]]
    current=$(gh api "$api/git/ref/tags/$tag" --jq .object.sha)
    [[ $current == "$previous" || $current == "$GITHUB_SHA" ]]
    # Keep the existing release URL. Stage the new packages first, retire the old ones after verification.
    cd "$work/assets"
    gh release upload "$tag" "${artifacts[@]:1}" --clobber
    if [[ $current == "$previous" ]]; then
        gh api --method PATCH "$api/git/refs/tags/$tag" -f sha="$GITHUB_SHA" -F force=false --silent
    fi
    gh release upload "$tag" "$archive" SHA256SUMS --clobber
    gh release download "$tag" --dir "$work/download"
    cmp SHA256SUMS "$work/download/SHA256SUMS"
    (cd "$work/download" && sha256sum --strict --check SHA256SUMS)
    [[ $(gh api "$api/git/ref/tags/$tag" --jq .object.sha) == "$GITHUB_SHA" ]]
    gh release edit "$tag" --notes-file "$work/notes.md"
    for old in "kaspersky-vm-metrics_${version}-1_amd64.deb" "kaspersky-vm-metrics-${version}-1.x86_64.rpm"; do
        if [[ -f $work/download/$old ]]; then gh release delete-asset "$tag" "$old" --yes; fi
    done
    [[ $(gh api "$api/releases/tags/$tag" --jq '.assets | length') == 4 ]]
    exit 0
fi

if release=$(gh release view "$tag" --json isDraft,targetCommitish); then
    if [[ $(jq -r .isDraft <<< "$release") == false ]]; then
        [[ $(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq .sha) == "$GITHUB_SHA" ]]
        echo "$tag is already published at $GITHUB_SHA"
        exit 0
    fi
    [[ $(jq -r .targetCommitish <<< "$release") == "$GITHUB_SHA" ]]
else
    gh release create "$tag" --draft --target "$GITHUB_SHA" \
        --title "Kaspersky VM Metrics $version" --notes-file "$work/notes.md"
fi

(cd "$work/assets" && gh release upload "$tag" "${artifacts[@]}" SHA256SUMS --clobber)
gh release download "$tag" --dir "$work/download"
[[ $(find "$work/download" -type f | wc -l) -eq 4 ]]
cmp "$work/assets/SHA256SUMS" "$work/download/SHA256SUMS"
(cd "$work/download" && sha256sum --strict --check SHA256SUMS)
gh release edit "$tag" --draft=false --latest
[[ $(gh api "repos/$GITHUB_REPOSITORY/commits/$tag" --jq .sha) == "$GITHUB_SHA" ]]
