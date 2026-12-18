#!/usr/bin/env bash
# Check the actual APK’s dropdown widget types on a disposable emulator only.
# No APK installation, vault setup or Autofill service change.
set -euo pipefail
cd "$(dirname "$0")"
serial=${1:?supply the disposable emulator serial, e.g. emulator-5554}
[[ "$serial" =~ ^emulator-[0-9]+$ ]] || { echo "Emulator only" >&2; exit 2; }
device=(adb -s "$serial")
[[ "$("${device[@]}" shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]] || exit 2
TC=${TC:-$HOME/raypass-mobile/.toolchain}
out=build/autofill-test
mkdir -p "$out"
javac --release 8 -cp "$TC/android.jar:build/classes" -d "$out" uitest/AutofillUiTest.java
java -cp "$TC/r8.jar" com.android.tools.r8.D8 --lib "$TC/android.jar" --classpath build/classes \
    --min-api 26 --output "$out/fixture.jar" "$out/app/solcrypt/AutofillUiTest.class"
dir=$("${device[@]}" shell mktemp -d /data/local/tmp/solcrypt-ui.XXXXXXXX | tr -d '\r')
[[ "$dir" =~ ^/data/local/tmp/solcrypt-ui\.[[:alnum:]]+$ ]] || exit 2
"${device[@]}" push "$out/fixture.jar" build/solcrypt.apk "$dir/"
"${device[@]}" shell "cd $dir && chmod 444 fixture.jar solcrypt.apk && CLASSPATH=\$PWD/fixture.jar:\$PWD/solcrypt.apk app_process /system/bin app.solcrypt.AutofillUiTest"
