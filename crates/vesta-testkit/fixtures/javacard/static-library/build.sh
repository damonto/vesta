#!/bin/sh
# Rebuild scalar-library.der using Oracle Java Card Converter 3.1 and Java 17.
# Set JC_TOOLS to the SDK and JC_EXPORTS to its 3.0.5 export-file directory.
set -eu
: "${JC_TOOLS:?set JC_TOOLS to the Oracle Java Card Tools directory}"
: "${JC_EXPORTS:?set JC_EXPORTS to the 3.0.5 export directory}"
src=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
mkdir "$build/lib" "$build/app"
library="$src/ScalarMath.java"
fixture=scalar-library
client="$src/ScalarClient.java"
case "${1-}" in
    field-methods) library="$src/field-methods/ScalarMath.java"; client="$src/field-methods/ScalarClient.java"; fixture=scalar-field-methods ;;
    fields) library="$src/fields/ScalarMath.java"; client="$src/fields/ScalarClient.java"; fixture=scalar-field-library ;;
    helpers) library="$src/helpers/ScalarMath.java"; fixture=scalar-helper-library ;;
    nested) library="$src/nested/ScalarMath.java"; fixture=nested-library ;;
    '') ;;
    *) exit 2 ;;
esac
javac --release 7 -d "$build/lib" "$library"
javac --release 7 -cp "$JC_TOOLS/lib/api_classic-3.0.5.jar:$build/lib" -d "$build/app" "$client"

convert() {
    if [ "$fixture" = scalar-field-library ] || [ "$fixture" = scalar-field-methods ]; then
        set -- -i "$@"
    fi
    java -cp "$JC_TOOLS/lib/*" com.sun.javacard.converter.Main -target 3.0.5 "$@"
}
verify() {
    java -Djc.home="$JC_TOOLS" -cp "$JC_TOOLS/lib/*" com.sun.javacard.offcardverifier.Verifier "$@"
}

convert -classdir "$build/lib" -d "$build/lib" -exportpath "$JC_EXPORTS" -out CAP EXP JCA \
    vesta.math 0xF0:0x56:0x45:0x53:0x55 1.0
convert -classdir "$build/app" -d "$build/app" -exportpath "$JC_EXPORTS:$build/lib" -out CAP JCA \
    -applet 0xF0:0x56:0x45:0x53:0x54:0x01 vesta.client.ScalarClient \
    vesta.client 0xF0:0x56:0x45:0x53:0x54 1.0
lib="$build/lib/vesta/math/javacard/math"
app="$build/app/vesta/client/javacard/client"
lang="$JC_EXPORTS/java/lang/javacard/lang.exp"
framework="$JC_EXPORTS/javacard/framework/javacard/framework.exp"
verify "$lang" "$lib.exp" "$lib.cap"
verify "$lang" "$framework" "$lib.exp" "$app.cap"
python3 "$src/../package.py" "$lib.cap" "$build/lib.der" --pe-id 42
set -- --pe-id 43
if [ "$fixture" = scalar-field-library ] || [ "$fixture" = scalar-field-methods ]; then
    set -- "$@" --additional-instance F0564553540102
fi
python3 "$src/../package.py" "$app.cap" "$build/app.der" "$@"
cat "$build/lib.der" "$build/app.der" > "$src/../$fixture.der"
