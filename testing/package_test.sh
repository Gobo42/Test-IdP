#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(cd -- "$script_dir/.." && pwd -P)"
package_version="1.0.0"
package_root="testidp-$package_version"
archive="$script_dir/$package_root.tar.gz"
extract_dir=""
archive_listing=""

cleanup() {
	if [[ -n "$extract_dir" && -d "$extract_dir" ]]; then
		rm -rf -- "$extract_dir"
	fi
}
trap cleanup EXIT INT TERM

fail() {
	printf 'FAIL: %s\n' "$*" >&2
	exit 1
}

assert_archive_entry() {
	local expected="$1"
	if ! grep -Fxq "$expected" <<<"$archive_listing"; then
		fail "archive is missing $expected"
	fi
}

outside_output=""
if outside_output="$(cd "$repo_root" && "$script_dir/package.sh" 2>&1)"; then
	fail "package.sh accepted invocation outside testing/"
fi
if [[ "$outside_output" != *"must be run from"* ]]; then
	fail "outside-directory failure did not explain the invocation requirement"
fi

cd "$script_dir"
./package.sh
[[ -f "$archive" ]] || fail "package did not create $package_root.tar.gz"
archive_listing="$(tar -tzf "$archive")"

assert_archive_entry "$package_root/"
assert_archive_entry "$package_root/testidp"
assert_archive_entry "$package_root/LICENSE"
assert_archive_entry "$package_root/README.md"
assert_archive_entry "$package_root/config.toml.example"
assert_archive_entry "$package_root/docs/"
assert_archive_entry "$package_root/docs/compatibility.md"
assert_archive_entry "$package_root/docs/images/admin/dashboard.png"
assert_archive_entry "$package_root/examples/"
assert_archive_entry "$package_root/examples/nginx/testidp-https.conf"

if grep -Eq '(^|/)[^/]*_test\.go$' <<<"$archive_listing"; then
	fail "archive contains a Go documentation-contract file"
fi
if grep -Fq "$package_root/docs/superpowers/" <<<"$archive_listing"; then
	fail "archive contains development specifications or plans"
fi
if grep -Fq "$package_root/testing/" <<<"$archive_listing"; then
	fail "archive contains testing runtime state"
fi
outside_entries="$(grep -Ev "^${package_root}(/|$)" <<<"$archive_listing" || true)"
if [[ -n "$outside_entries" ]]; then
	fail "archive contains an entry outside the $package_root/ root"
fi

extract_dir="$(mktemp -d "$script_dir/.package-test.XXXXXX")"
tar -xzf "$archive" -C "$extract_dir"
binary="$extract_dir/$package_root/testidp"
binary_description="$(file "$binary")"
if [[ "$binary_description" != *"ELF 64-bit"* ||
	"$binary_description" != *"x86-64"* ]]; then
	fail "binary is not Linux AMD64: $binary_description"
fi
[[ -x "$binary" ]] || fail "packaged binary is not executable"
version_output="$("$binary" -version)"
if [[ "$version_output" != "testidp 1.0.0" ]]; then
	fail "packaged version = $version_output, want testidp 1.0.0"
fi

before="$(sha256sum "$archive")"
if GOFLAGS="-definitely-invalid-package-test-flag" ./package.sh >/dev/null 2>&1; then
	fail "package unexpectedly succeeded with invalid GOFLAGS"
fi
after="$(sha256sum "$archive")"
[[ "$before" == "$after" ]] || fail "failed build replaced the existing archive"

printf 'PASS: release package contract\n'
