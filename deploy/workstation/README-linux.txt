Ravnir Workstation for Linux (x86-64)
====================================

One examiner, this machine only. The API, the analysis runner and the console listen on 127.0.0.1.
Everything it needs is inside this folder, including its own Python and Node.js. Requires glibc 2.17 or newer.

  1. Check the download:      sha256sum -c ravnir-workstation-*.tar.gz.sha256
  2. Unpack it anywhere:      tar -xzf ravnir-workstation-*.tar.gz
  3. Initialise once:         ./ravnir-workstation-*/bin/ravnir-workstation init
  4. Start:                   ./ravnir-workstation-*/bin/ravnir-workstation start
  5. Stop:                    ./ravnir-workstation-*/bin/ravnir-workstation stop

`init` prints where the generated passwords are stored (files only you can read). Sign in as `admin` to install your licence;
without a licence Ravnir opens read-only. Do case work as `examiner`.

Third-party analysis tools (The Sleuth Kit, capa, FLOSS, ExifTool, qpdf) are not included. The System page shows which tools are
available on this machine; analyses that need a missing tool report it as unavailable, never as a clean result. Where the kernel
offers Landlock and seccomp, tools run confined, and every result records what was enforced.

Your data stays in ~/.local/share/ravnir-workstation (or $ARGUS_WORKSTATION_HOME), mode 0700. Nothing is sent anywhere.
Back it up while Ravnir is stopped.
