set -eu
src="$(pwd)/wallet5/android"
cd "$BUILD_DIR"
export PATH="$PWD/android-15:$PATH"
mkdir -p classes281
"$KOTLIN_HOME/bin/kotlinc" -language-version 2.0 -no-stdlib -no-reflect -jvm-target 1.8 -classpath "android-35/android.jar:$KOTLIN_STD" "$src/DeviceSecurity.kt" -d classes281
std="$KOTLIN_STD"
java -jar ecj.jar -classpath "classes281:$std" -source 1.8 -target 1.8 -proc:none -bootclasspath android-35/android.jar:android-15/core-lambda-stubs.jar -d classes281 "$src/Main.java"
aapt2 compile --dir "$src/res" -o compiled.zip
aapt2 link -A "$src/../web" --manifest "$src/AndroidManifest.xml" -I android-35/android.jar -o base.apk compiled.zip
d8 "$std" --lib android-35/android.jar --min-api 30 $(find classes281 -name '*.class')
zip -q base.apk classes.dex
zipalign -f 4 base.apk aligned.apk
apksigner sign --ks test.jks --ks-pass file:pass --out MSL-Pay-28.1.apk aligned.apk
apksigner verify --verbose MSL-Pay-28.1.apk
aapt dump badging MSL-Pay-28.1.apk | head -8
