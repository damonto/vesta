#!/usr/bin/env bash
# Run from the repository root after a native release build with --target.
set -euo pipefail
export LC_ALL=C

if (( $# < 3 || $# > 4 )); then
    echo 'Usage: package.sh TARGET RSP_EDITION IDENTIFIER [OUTPUT_DIR]' >&2
    exit 2
fi
target=$1
edition=$2
identifier=$3
output_dir=${4:-dist}

case "$target" in
    x86_64-unknown-linux-gnu) machine='Advanced Micro Devices X86-64' ;;
    aarch64-unknown-linux-gnu) machine='AArch64' ;;
    *) echo "Unsupported target: $target" >&2; exit 2 ;;
esac
case "$edition" in
    rsp-v2) sgp_version=2.5.0 ;;
    rsp-v3) sgp_version=3.1.0 ;;
    *) echo "Unsupported RSP edition: $edition" >&2; exit 2 ;;
esac
if [[ ! $identifier =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]]; then
    echo 'Identifier must start with an alphanumeric character and contain only letters, digits, ., _, + or -.' >&2
    exit 2
fi

binary="target/$target/release/vesta"
version=$(cargo metadata --locked --no-deps --format-version 1 | python3 -c '
import json, sys
print(next(p["version"] for p in json.load(sys.stdin)["packages"] if p["name"] == "vesta-host"))
')
expected_version="vesta $version (SGP.22 $sgp_version)"
if [[ $("$binary" --version) != "$expected_version" ]]; then
    echo "Binary version does not match $expected_version" >&2
    exit 1
fi
actual_machine=$(readelf -h "$binary" | sed -n 's/^ *Machine: *//p')
if [[ $actual_machine != "$machine" ]]; then
    echo "Binary architecture does not match $target: $actual_machine" >&2
    exit 1
fi
dependencies=$(ldd "$binary")
if [[ $dependencies == *'not found'* ]]; then
    echo "Unresolved dynamic libraries: $dependencies" >&2
    exit 1
fi

name="vesta-$identifier-$target-$edition"
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
install -d -m 0755 "$temporary/$name"
install -m 0755 "$binary" "$temporary/$name/vesta"
install -m 0644 README.md LICENSE "$temporary/$name/"
{
    printf 'Package: vesta\nVersion: %s\nIdentifier: %s\n' "$version" "$identifier"
    printf 'Commit: %s\nTarget: %s\nRSP edition: %s\n' "$(git rev-parse HEAD)" "$target" "$edition"
    printf '\nToolchain:\n'
    rustc --version --verbose
    cargo --version
    printf '\nBuild operating system:\n'
    cat /etc/os-release
    printf '\nDynamic library dependencies:\n%s\n' "$dependencies"
} > "$temporary/$name/BUILD-INFO.txt"
chmod 0644 "$temporary/$name/BUILD-INFO.txt"
tar -czf "$temporary/$name.tar.gz" -C "$temporary" "$name"

# Verify and exercise the extracted artifact before exposing it for upload.
mkdir "$temporary/extracted"
tar -xzf "$temporary/$name.tar.gz" -C "$temporary/extracted"
extracted="$temporary/extracted/$name"
for file in vesta README.md LICENSE BUILD-INFO.txt; do
    cmp "$temporary/$name/$file" "$extracted/$file"
done
[[ $(stat -c '%a' "$extracted/vesta") == 755 ]]
[[ $("$extracted/vesta" --version) == "$expected_version" ]]
"$extracted/vesta" --help
"$extracted/vesta" init "$temporary/card.db" 89049032123451234512345678901235
[[ -s $temporary/card.db ]]

mkdir -p -- "$output_dir"
mv -- "$temporary/$name.tar.gz" "$output_dir/$name.tar.gz"
printf 'Packaged %s/%s.tar.gz\n' "$output_dir" "$name"
