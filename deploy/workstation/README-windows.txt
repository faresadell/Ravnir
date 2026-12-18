ARGUS Workstation for Windows (x64)
===================================

One examiner, this PC only. The API, the analysis runner and the console listen on 127.0.0.1.
Everything it needs is inside this folder, including its own Python and Node.js. Requires Windows 10 or 11 (x64).

  1. Check the download (PowerShell):
       (Get-FileHash argus-workstation-*.zip -Algorithm SHA256).Hash   and compare it with the .sha256 file
  2. Extract the zip to a folder you own, for example C:\Users\you\ARGUS
  3. Open a Command Prompt in that folder and initialise once:   argus-workstation.cmd init
  4. Start:                                                      argus-workstation.cmd start
  5. Stop:                                                       argus-workstation.cmd stop

Preview builds are not yet code-signed: Windows SmartScreen may warn before the first run. Released builds carry an
Authenticode signature.

'init' prints where the generated passwords are stored. The data folder is restricted to your account with an ACL.
Sign in as 'admin' to install your licence; without a licence ARGUS opens read-only. Do case work as 'examiner'.

Analysis on Windows: ARGUS's own parsers and detection rules run as on Linux, including Windows event logs (EVTX),
registry hives and the other Windows artefacts it parses. Third-party tools (The Sleuth Kit, capa, FLOSS, ExifTool, qpdf)
are not included and are never started on Windows, because ARGUS has no confinement backend here: analyses that need one
report it as unavailable, never as a clean result. Use a Linux workstation or server for tool-based analysis.

Your data stays in %LOCALAPPDATA%\ARGUS Workstation (or %ARGUS_WORKSTATION_HOME%). Nothing is sent anywhere.
Back it up while ARGUS is stopped.
