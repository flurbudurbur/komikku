{ pkgs, lib, ... }:

{
  # See AGENTS.md for the full agent/build guide this environment is derived from.
  # Komikku: Android manga reader, min SDK 26 / target+compile SDK 36, JVM 17 / Kotlin.

  # Full IDE for interactive testing (emulator, device manager, debugger) —
  # separate from the `android` integration below, which stays build-only.
  packages = [ pkgs.android-studio ];

  # https://devenv.sh/languages/
  languages.java = {
    enable = true;
    # AGENTS.md: "JDK 17" (buildSrc/AndroidConfig.kt pins JavaVersion.VERSION_17).
    jdk.package = pkgs.jdk17;
  };

  # https://devenv.sh/integrations/android/
  # Mirrors the Cursor Cloud setup in AGENTS.md: platform 36, build-tools 35.0.1,
  # platform-tools + cmdline-tools, with local.properties written automatically.
  android = {
    enable = true;
    platforms.version = [ "36" ];
    buildTools.version = [ "35.0.1" "35.0.0" ];

    # No native (NDK) code, emulator, or device use in this repo/CI —
    # keep the closure small by skipping the pieces Komikku doesn't need.
    ndk.enable = false;
    emulator.enable = false;
    systemImages.enable = false;
    sources.enable = false;
    googleAPIs.enable = false;
    googleTVAddOns.enable = false;
    extras = [ ];
  };

  enterShell = ''
    echo "Komikku dev environment"
    echo "  JAVA_HOME:    $JAVA_HOME"
    echo "  ANDROID_HOME: $ANDROID_HOME"
    echo "Use ./gradlew (wrapper) for all builds, e.g.:"
    echo "  ./gradlew spotlessApply spotlessCheck assembleDebug"
    echo "Run 'android-studio' for interactive testing (emulator, device manager)."
  '';

  # https://devenv.sh/tests/
  enterTest = ''
    ./gradlew --version
  '';
}
