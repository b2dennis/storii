# storii for Windows

A native WinUI 3 app (C#, .NET 9, Windows App SDK) on top of `StoriiCore`, a C# port of the client logic that is
checked against the shared vectors in `../testdata`.

- `StoriiCore/` – crypto, items, TOTP, sharing, backups, password health, quick search, API client and the vault
  (the same `%APPDATA%\storii\state.json` as the Go CLI and tray, so they stay in step). No Windows dependencies.
- `StoriiCore.Tests/` – xunit: shared vectors, unit tests and, with `STORII_E2E_SERVER` set, a round trip against a
  real server (`go run ./cmd/storii-devserver`). Never point it at production.
- `Storii/` – the app. Code-only UI (no XAML files): setup and unlock (master password or Windows Hello), the vault
  with search, details and editing, websites, shares, trash, password health, backups and settings.

## Build

```
dotnet test StoriiCore.Tests
dotnet build Storii -p:Platform=x64          # or ARM64
dotnet publish Storii -c Release -p:Platform=x64 -p:EnableMsixTooling=true   # self-contained, in Storii/bin/x64/Release/.../publish
```

`package.ps1` builds the release zips and installers (`Storii.wxs`, WiX 5; x64 and ARM64) into `build\windows-app`.

Build from a short path (e.g. `C:\src\storii`): `makepri.exe` doesn't support long paths, and the build fails with
`PRI175 … cannot find the path specified` when the `obj` path passes 260 characters.

On Windows the app builds self-contained (Windows App SDK included), so it needs no runtime installs.

On Linux the app can only be compile-checked: `dotnet build Storii -t:Compile -p:Platform=x64`. Packaging needs
Windows tools (`makepri.exe`, `mt.exe`).

## Notes

- Copied secrets are kept out of clipboard history and cloud clipboard and cleared after the configured time.
- Windows Hello: Hello signs a fixed random challenge with a key in the TPM; the signature's hash seals the vault key in
  `%APPDATA%\storii\app.json`. Turning Hello off or logging out removes it.
- Import (Settings → Backups): `StoriiCore/Import.cs`, the same rules and shared cases as `internal/importer`.
- The tray (`cmd/storii-tray`, Go) keeps the global hotkey and the passkey provider; both read the same state file.
