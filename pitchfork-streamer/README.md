# Pitchfork Streamer Safe — build experimental

Source: [yoramvandevelde/pitchforklauncher](https://github.com/yoramvandevelde/pitchforklauncher), exact tag `2026.10.14`.

The patch in this branch introduces these changes to the Google TV Streamer:
- Keep stock Google TV packages enabled. The dangerous `disable-default-launcher` recipe is blocked.
- Treat the accessibility-based Home override as an effective Home screen, avoiding unwanted Back navigation to stock Google TV.
- Suppress duplicate Home launches within 500 ms.
- Use a distinct app ID `io.sifft.pitchforklauncher.streamer` and visible name `Pitchfork Streamer (Test)` so it can coexist with the original launcher.

The build workflow compiles with Flutter 3.47.7, Java 25, Android ARM/ARM64 and runs analyzer/tests before producing the signed APK.

**TEST-ONLY SIGNATURE:** GitHub Actions generates an ephemeral signing key per run. To update a build from a different run, a reinstall is required; back up launcher settings first. A stable, securely retained signing key is required before a long-lived release.

Installation test: keep Google's launcher, Cast packages, and Projectivy installed; disable other accessibility Home overrides before enabling Pitchfork Streamer's override. If anything fails, disable the test variant's accessibility service. Never disable `com.google.android.tungsten.setupwraith` or `com.google.android.apps.tv.launcherx`.

No launcher has been installed remotely as part of this build process.
