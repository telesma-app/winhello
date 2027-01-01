# telesma-app/winhello

[![Go Reference](https://pkg.go.dev/badge/github.com/telesma-app/winhello.svg)](https://pkg.go.dev/github.com/telesma-app/winhello)
[![Go](https://github.com/telesma-app/winhello/actions/workflows/go.yml/badge.svg)](https://github.com/telesma-app/winhello/actions/workflows/go.yml)

Go bindings for Windows Hello and external security keys via the Windows WebAuthn API.
Requires Windows 10 or later (`amd64` or `arm64`) and [Go 1.27.3+](go.mod). No cgo required.

> [!WARNING]
> The public API may change during `v0.x`.

## Installation

```sh
go get github.com/telesma-app/winhello@latest
```

`@latest` installs a release. This README tracks `master`.

### Migrating from go-ctap

Update imports, remove any `replace` for `github.com/go-ctap/winhello`,
then run the command above and `go mod tidy`.

| Usage | Import |
| --- | --- |
| `github.com/go-ctap/winhello` (before v0.2.0) | `github.com/telesma-app/winhello` |
| Descriptors, hints, transports and entities from `ctaphid/pkg/webauthntypes` | `github.com/telesma-app/ctap/credential` |
| Extension inputs | `github.com/telesma-app/ctap/webauthn` |
| Hidden window | `github.com/telesma-app/winhello/pkg/hiddenwindow` (omit `/pkg` on v0.2.1) |

If your fork provided `window.GetForegroundWindow`, use your own window handle
or `windows.GetForegroundWindow()` from `golang.org/x/sys/windows`. Check for a zero handle.

## Quick start

```go
package main

import (
	"fmt"
	"log"

	"github.com/telesma-app/winhello"
)

func main() {
	fmt.Printf("WebAuthn API version: %d\n", winhello.APIVersionNumber())

	available, err := winhello.IsUserVerifyingPlatformAuthenticatorAvailable()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Windows Hello available: %t\n", available)
}
```

`APIVersionNumber() == 0` replaces the `InitError` check in some forks.
Use `errors.Is(err, errors.ErrUnsupported)` for missing APIs or features.
Handle user cancellation separately. External keys can work without Windows Hello.

## Request options

`MakeCredential` and `GetAssertion` round positive timeouts up to milliseconds.
Windows treats the timeout as a hint. Zero selects the default.
Negative timeouts and values over 4,294,967,295 ms fail.
Embedded NULs in Windows strings return an error wrapping `syscall.EINVAL`.

| Minimum WebAuthn API | Feature |
| --- | --- |
| 1 | External security keys and credential allow/exclude lists |
| 2 | `credProtect` |
| 3 | `credBlob`, `minPinLength` and enterprise attestation |
| 4 | PRF or `hmac-secret` evaluation during authentication, private browsing |
| 5 | `largeBlob` support and operations |
| 6 | Enable PRF at registration |
| 7 | Autofill and JSON extensions |
| 8 | Credential hints, PRF evaluation at registration, `hmac-secret-mc` and third-party payment |
| 9 | Explicit authenticator ID, remote web origin and request/creation options JSON |

On API versions below 8, credential hints are ignored.
Use `WinHelloAuthenticatorAttachmentCrossPlatform` to request an external key.

At registration, `largeBlob` requires API 5 and `RequireResidentKey: true`.
Otherwise the library omits `preferred` and rejects `required`. If Windows creates
a credential without required support, `MakeCredential` returns **both** a response
and an error wrapping `errors.ErrUnsupported`. Use `response.CredentialID` for cleanup.

## Examples

`go run ./cmd/example` creates a Windows Hello passkey for `example.org`, uses it
and attempts to delete it. The [example](cmd/example/main.go) uses placeholder
client data. Supply your own challenge and validate both responses in production.

### WinHello Passkey Demo

The [WinHello Passkey Demo example](cmd/gopassmanager) uses
[`pluginauthenticator.Serve`](pkg/pluginauthenticator) and stores one ES256
passkey per Windows user. It requires Windows 11 24H2 build 26100.6725 or
later, Windows Hello, and the Windows SDK's `mt.exe` on `PATH`. The staging
script embeds a manifest that suppresses the console on COM activation.

For a local browser test, enable [Developer Mode](https://learn.microsoft.com/windows/advanced-settings/developer-mode).
Run from the repository root. Use `arm64` on Windows on Arm.

```powershell
$layout = Join-Path $env:LOCALAPPDATA 'WinHelloPluginPackage'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\cmd\gopassmanager\stage-plugin.ps1 -Architecture amd64 -Destination $layout
if ($LASTEXITCODE -ne 0) { throw 'Could not stage WinHello Passkey Demo' }
Add-AppxPackage -Register (Join-Path $layout 'AppxManifest.xml') -ErrorAction Stop
$provider = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\winhello-plugin.exe'
& $provider register
```

1. Enable **WinHello Passkey Demo** in **Settings > Accounts > Passkeys > Advanced options**.
2. In [WebAuthn.io](https://webauthn.io/?regUserVerification=required&attestation=none&discoverableCredential=required&regPubKeyAlgs=es256&authUserVerification=required),
   register a test username. Choose **WinHello Passkey Demo** and confirm Windows Hello.
3. Stop the provider, then authenticate with the same username in the same tab.
   Select the saved passkey in the Windows picker. Windows starts a new provider process.

   ```powershell
   Get-Process plugin | Where-Object Path -eq (Join-Path $layout 'plugin.exe') | Stop-Process
   ```

For a clean rerun, unregister the provider and remove the demo credential
at `%LOCALAPPDATA%\WinHelloDemo\credential.dat`.

For sparse MSIX, pass `-Sparse` to the staging script. Pack the resulting
`Identity` directory with `MakeAppx.exe pack /nv`, sign the package with a
trusted `CN=GoPass` certificate, and install it with
`Add-AppxPackage -Path <msix> -ExternalLocation <staged App directory>`.
Run `App\plugin.exe register`. Uninstall the loose package before switching
layouts. [Microsoft sparse MSIX guide](https://learn.microsoft.com/windows/apps/desktop/modernize/grant-identity-to-nonpackaged-apps)

For assertion field overrides, see [`CTAPCBORGetAssertionResponse`](types_plugin_windows.go).

## API coverage

- [x] WebAuthNAuthenticatorGetAssertion
    - [x] WebAuthNFreeAssertion
- [x] WebAuthNAuthenticatorMakeCredential
    - [x] WebAuthNFreeCredentialAttestation
- [x] WebAuthNCancelCurrentOperation
- [x] WebAuthNDeletePlatformCredential
- [x] WebAuthNGetApiVersionNumber
- [x] WebAuthNGetCancellationId
- [x] WebAuthNGetAuthenticatorList
    - [x] WebAuthNFreeAuthenticatorList
- [x] WebAuthNGetErrorName
- [x] WebAuthNGetPlatformCredentialList
    - [x] WebAuthNFreePlatformCredentialList
- [x] WebAuthNGetW3CExceptionDOMError
- [x] WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable

## Development

Default tests run without an authenticator. Hidden window tests need a Windows
desktop. Plugin encoding tests skip missing encoders and those that return `E_NOTIMPL`.

```powershell
go test ./...
go vet ./...
go mod tidy -diff
```

### Interactive tests

Use a test account and a dedicated PRF-capable key. The platform test creates
and deletes its own passkey. The external key test compares two PRF evaluations
on a fresh non-resident credential. Interrupting a test can prevent cleanup.

```powershell
$env:WINHELLO_TESTS = '1'
try {
    go test -count=1 -v -run '^(TestPlatformCredentialLifecycle|TestCrossPlatformPRF)$' .
} finally {
    Remove-Item Env:WINHELLO_TESTS
}
```

For plugin tests, enable the demo provider and set `WINHELLO_PLUGIN_TESTS=1`
only for `go test -count=1 -v -run '^TestPlugin' .`. The metadata test adds
and removes a single test entry.

### Cross-compiling from macOS or Linux

```sh
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...
GOOS=windows GOARCH=arm64 CGO_ENABLED=0 go build ./...
```

## License

[Apache License 2.0](LICENSE).
