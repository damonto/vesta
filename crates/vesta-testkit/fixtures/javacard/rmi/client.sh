#!/bin/sh
set -eu
sdk=$1
shift
fixture=$(cd "$(dirname "$0")" && pwd)
extra=import/app
if [ "${1-}" = --inherited ]; then
    extra=inherited
    shift
fi
classes=$(mktemp -d)
trap 'rm -rf -- "$classes"' EXIT
javac -encoding UTF-8 -proc:none -cp "$sdk/lib/tools.jar:$sdk/lib/api_classic-3.1.0.jar" -d "$classes" \
    "$fixture/unicode/𐐀I.java" "$fixture/unicode/Écho.java" "$fixture/wide/WideAdder.java" "$fixture/Adder.java" "$fixture/AdderClient.java" "$fixture/import/api/demo/api/Counter.java" \
    "$fixture/$extra/vesta/demo/Extra.java"
java -cp "$classes:$sdk/lib/tools.jar:$sdk/lib/api_classic-3.1.0.jar" AdderClient "$@"
