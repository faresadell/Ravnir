Ravnir Workstation for macOS
===========================

One examiner, this Mac only. The API, the analysis runner and the console listen on 127.0.0.1.
Everything it needs is inside this folder, including its own Python and Node.js. Requires macOS 11 or newer.

  1. Check the download (Terminal):  shasum -a 256 -c ravnir-workstation-*.tar.gz.sha256
  2. Unpack it anywhere:             tar -xzf ravnir-workstation-*.tar.gz
  3. Initialise once:                ./ravnir-workstation-*/bin/ravnir-workstation init
  4. Start:                          ./ravnir-workstation-*/bin/ravnir-workstation start
  5. Stop:                           ./ravnir-workstation-*/bin/ravnir-workstation stop

Unpack with `tar` in Terminal as shown. Preview builds are not yet notarised by Apple: if the archive was opened with Finder, macOS
may refuse to run the bundled Python or Node.js. Released builds are signed with a Developer ID and notarised.

`init` prints where the generated passwords are stored (files only you can read). Sign in as `admin` to install your licence;
without a licence Ravnir opens read-only. Do case work as `examiner`.

Analysis on macOS: Ravnir's own parsers and detection rules run as on Linux. Third-party tools (The Sleuth Kit, capa, FLOSS,
ExifTool, qpdf) are not included, and Ravnir has no confinement backend on macOS, so it does not start them unconfined: analyses that
need one report it as unavailable, never as a clean result. Use a Linux workstation or server for tool-based analysis.

Your data stays in ~/Library/Application Support/Ravnir Workstation (or $ARGUS_WORKSTATION_HOME), mode 0700. Nothing is sent
anywhere. Back it up while Ravnir is stopped.
