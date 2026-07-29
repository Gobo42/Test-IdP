#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/.." && pwd -P)"
package_version="1.0.0"
package_root="testidp-$package_version"
output="$script_dir/$package_root.tar.gz"
stage_dir=""
temporary_archive=""

cleanup() {
	if [[ -n "$stage_dir" && -d "$stage_dir" ]]; then
		rm -rf -- "$stage_dir"
	fi
	if [[ -n "$temporary_archive" && -f "$temporary_archive" ]]; then
		rm -f -- "$temporary_archive"
	fi
}
trap cleanup EXIT INT TERM

if [[ "$PWD" != "$script_dir" ]]; then
	printf 'error: package.sh must be run from %s\n' "$script_dir" >&2
	exit 1
fi

for command_name in go tar mktemp mkdir cp find mv rm; do
	if ! command -v "$command_name" >/dev/null 2>&1; then
		printf 'error: required command not found: %s\n' "$command_name" >&2
		exit 1
	fi
done

for required_path in \
	"$repo_root/go.mod" \
	"$repo_root/cmd/testidp" \
	"$repo_root/LICENSE" \
	"$repo_root/README.md" \
	"$repo_root/config.toml.example" \
	"$repo_root/docs" \
	"$repo_root/examples"; do
	if [[ ! -e "$required_path" ]]; then
		printf 'error: required project path not found: %s\n' "$required_path" >&2
		exit 1
	fi
done

stage_dir="$(mktemp -d "$script_dir/.package-stage.XXXXXX")"
temporary_archive="$(mktemp "$script_dir/.$package_root.tar.gz.XXXXXX")"
package_dir="$stage_dir/$package_root"
mkdir -p "$package_dir"

(
	cd "$repo_root"
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
		go build -trimpath -o "$package_dir/testidp" ./cmd/testidp
)

cp "$repo_root/LICENSE" "$package_dir/LICENSE"
cp "$repo_root/README.md" "$package_dir/README.md"
cp "$repo_root/config.toml.example" "$package_dir/config.toml.example"
cp -R "$repo_root/docs" "$package_dir/docs"
cp -R "$repo_root/examples" "$package_dir/examples"

rm -rf -- "$package_dir/docs/superpowers"
find "$package_dir/examples" -type f -name '*_test.go' -delete

tar -C "$stage_dir" -czf "$temporary_archive" "$package_root"
mv -f -- "$temporary_archive" "$output"
temporary_archive=""

printf 'Created %s\n' "$output"
