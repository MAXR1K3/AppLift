# AppLift development

Use this GitHub repository as the source of truth. Start changes from the current main branch. Use GitHub-hosted macOS Actions for builds and tests. Do not depend on a developer Mac, its caches, local paths, signing identities or installed applications.

Keep generated helper source, archives, diagnostics, receipts, backups and credentials out of Git. Build the embedded helper from NativeHelper/main.m before Swift compilation. Test only with disposable fixtures and without administrator privileges. Report the exact run and any unverified behaviors. Keep Releases separate from CI artifacts and publish only when requested.
