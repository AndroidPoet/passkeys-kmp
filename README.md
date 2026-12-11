<p align="center">
  <img src="art/passkeys-kmp.png" alt="passkeys-kmp — Simple. Secure. Passwordless." width="560"/>
</p>

<h1 align="center">Passkeys KMP</h1>

<p align="center"><b>Simple. Secure. Passwordless.</b></p>

<p align="center">
  <a href="https://central.sonatype.com/artifact/io.github.androidpoet/passkeys"><img alt="Maven Central" src="https://img.shields.io/maven-central/v/io.github.androidpoet/passkeys?color=blue&label=Maven%20Central"/></a>
  <a href="https://kotlinlang.org"><img alt="Kotlin" src="https://img.shields.io/badge/Kotlin-2.1.10-7F52FF?logo=kotlin&logoColor=white"/></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/License-MIT-green.svg"/></a>
</p>

<p align="center">
  <img alt="badge-android" src="http://img.shields.io/badge/-android-6EDB8D.svg?style=flat"/>
  <img alt="badge-ios" src="http://img.shields.io/badge/-ios-CDCDCD.svg?style=flat"/>
  <img alt="badge-macos" src="http://img.shields.io/badge/-macos-111111.svg?style=flat"/>
  <img alt="badge-windows" src="http://img.shields.io/badge/-windows-4D76CD.svg?style=flat"/>
  <img alt="badge-linux" src="http://img.shields.io/badge/-linux-FEC701.svg?style=flat"/>
  <img alt="badge-wasm" src="https://img.shields.io/badge/-wasm-624FE8.svg?style=flat"/>
  <img alt="badge-jvm" src="http://img.shields.io/badge/-jvm-DB413D.svg?style=flat"/>
</p>

<p align="center">
One common <b>passkeys</b> API for Kotlin Multiplatform, backed by real native
authenticators on Android, iOS, macOS, Windows, Linux, browser (Wasm), and JVM/Compose Desktop.
</p>

## Install

```kotlin
implementation("io.github.androidpoet:passkeys:0.5.0")               // core SDK
implementation("io.github.androidpoet:passkeys-compose:0.5.0")       // rememberPasskeyClient() (Compose MP)
implementation("io.github.androidpoet:passkeys-auth-session:0.5.0")  // web / OAuth sign-in (Android, iOS)
implementation("io.github.androidpoet:passkeys-webview:0.5.0")       // passkeys inside a WebView (Android)
implementation("io.github.androidpoet:passkeys-server:0.5.0")        // Ktor Relying Party (JVM server)
implementation("io.github.androidpoet:passkeys-ktor:0.5.0")          // client for passkeys-server's routes
testImplementation("io.github.androidpoet:passkeys-testing:0.5.0")   // fakes + a software authenticator
```

## Usage

One call site, every platform — `create` / `authenticate` return a `PasskeyResult`:

```kotlin
val passkeys = rememberPasskeyClient()   // resolves the platform client + its UI anchor

when (val result = passkeys.create(registrationOptionsJson)) {   // or .authenticate(...)
    is PasskeyResult.Success -> sendToBackend(result.value.rawJson) // verify on your server
    is PasskeyResult.Failure -> handle(result.error.code, result.error.message)
}
```

Ask first what the device can do, to decide whether to offer passkeys at all:

```kotlin
val can = passkeys.capabilities()   // never fails; unknown means false
if (can.passkeyPlatformAuthenticator) showCreatePasskeyButton()
if (PasskeyCapabilities.EXTENSION_PRF in can.extensions) offerEndToEndEncryption()
```

## Platforms

| Platform | Authenticator | Anchor (auto via Compose) | One-time setup |
| --- | --- | --- | --- |
| Android (API 28+) | Fingerprint / face / PIN | `Activity` | `assetlinks.json` |
| iOS 16+ | Face ID / Touch ID | `UIWindow` | entitlement + AASA |
| macOS 13+ | Touch ID | `NSWindow` | entitlement + AASA |
| JVM / Compose Desktop | Touch ID (macOS), Windows Hello (Windows) | window handle | macOS: signed `.app` + entitlement |
| Browser (Wasm) | Platform / security key | — | HTTPS |
| Windows 10 1903+ | Windows Hello / security key | `HWND` | — |
| Linux | Roaming USB/NFC key only (PIN supported) | — | `libfido2` + udev rules |

Same shared `create` call, each platform's own native authenticator UI:

| Android — Credential Manager | macOS — Touch ID | Browser (Wasm) |
| :---: | :---: | :---: |
| <img src="art/screenshots/android.png" alt="Android Credential Manager passkey sheet" width="240"/> | <img src="art/screenshots/macos.png" alt="macOS Touch ID save-passkey dialog" width="320"/> | <img src="art/screenshots/web.png" alt="Browser passkey dialog" width="320"/> |

## Domain setup

A passkey is bound to your domain, so each platform needs proof you own it. Host these
two files under `https://your-domain.com/.well-known/` (web just needs HTTPS):

```jsonc
// assetlinks.json  (Android)
[{ "relation": ["delegate_permission/common.get_login_creds"],
   "target": { "namespace": "android_app", "package_name": "com.your.app",
               "sha256_cert_fingerprints": ["YOUR:APP:SIGNING:SHA256"] } }]
```

```jsonc
// apple-app-site-association  (iOS + macOS — no extension, served as application/json)
{ "webcredentials": { "apps": ["TEAMID.com.your.app"] } }
```

Then add the **Associated Domains** entitlement to your Apple target:

```xml
<key>com.apple.developer.associated-domains</key>
<array><string>webcredentials:your-domain.com</string></array>
```

## Verify on your server

The SDK only runs the device ceremony — a passkey is trustworthy **only after your backend
verifies it**. Your server generates a fresh `challenge` into the options JSON, you pass that
to `create` / `authenticate`, then POST `result.value.rawJson` back to verify and store it.
Use a maintained WebAuthn server library — [java-webauthn-server](https://github.com/Yubico/java-webauthn-server),
[webauthn4j](https://github.com/webauthn4j/webauthn4j), [SimpleWebAuthn](https://simplewebauthn.dev/),
or [py_webauthn](https://github.com/duo-labs/py_webauthn) — to check the challenge, origin,
RP ID, signature, and sign-count. `rawJson` carries every field they expect. On a Kotlin/JVM
backend you can use this project's own [`passkeys-server`](#server-relying-party) module.

<details>
<summary><b>JVM / Compose Desktop — native macOS and Windows passkeys</b></summary>

On macOS, `JvmPasskeyClient` drives the real Touch ID ceremony via a bundled native backend
(`libPasskeysNative.dylib`, a Swift + JNI shim over AuthenticationServices). The ceremony
**only runs from a signed `.app`** carrying the restricted `com.apple.developer.associated-domains`
entitlement with an embedded provisioning profile — a bare `java -jar` will not launch.

On Windows (x64), it drives Windows Hello and security keys through a bundled
`PasskeysWindows.dll`: the Kotlin/Native Windows client built as a JNI library. No setup.

On Linux (or if the native backend can't load) the client fails loud; use browser handoff:

```kotlin
PasskeyBrowserHandoff.open("https://your-rp.example/passkey/sign-in")
```
</details>

<details>
<summary><b>Extensions: PRF, largeBlob, credProps</b></summary>

PRF derives a stable secret from a passkey, e.g. a key for end-to-end encryption. No JSON needed:

```kotlin
when (val result = passkeys.authenticate(options.withPrf(salt))) {   // same salt, same secret
    is PasskeyResult.Success -> {
        val key = result.value.prfOutput?.first                      // 32 bytes, stays on the device
        sendToBackend(result.value.withoutPrfOutput().rawJson)
    }
    is PasskeyResult.Failure -> handle(result.error)
}
```

- Apple: `largeBlob` iOS 17+ / macOS 14+ — `prf` iOS 18+ / macOS 15+ — `excludeCredentials` iOS 17.4+ / macOS 13.5+
- Windows: `prf`, `largeBlob` and `credProps` when the installed `webauthn.dll` supports them
- Linux: `prf` on security keys with `hmac-secret`; no `largeBlob`
- JVM desktop: `prf` on macOS 15+ and as on Windows above
- A platform that can't honour a requested extension fails with `PasskeyException.Unsupported`
  before any UI; `capabilities().extensions` tells you up front
- Extension outputs are preserved in `rawJson.clientExtensionResults`. **`prf.results` is
  client-side key material**: keep it on the device and strip it (`withoutPrfOutput()`) from
  anything you log or send to a server that does not need it.
</details>

<details>
<summary><b>Linux — security keys only</b></summary>

No platform/biometric authenticator, so `LinuxPasskeyClient` supports roaming USB/NFC security
keys via libfido2. Requires `libfido2-dev` / `libfido2-devel` and udev rules granting non-root
access. Platform and phone/hybrid passkeys fail with a typed `PasskeyException`.

Keys with a PIN need a prompt; with several keys attached, choose one:

```kotlin
LinuxPasskeyClient(
    pinPrompt = { attemptsLeft, retry -> askUserForPin(attemptsLeft, retry) },   // null = cancel
    keySelector = { keys -> letUserPick(keys) },                                 // default: first key
)
```
</details>

## More ways to sign in

Each one is optional. Full details are in the [usage guide](https://androidpoet.github.io/passkeys-kmp/usage).

### Web sign-in

Already have a sign-in page on your website, or use OAuth? Open it in the
system sign-in browser and get the redirect back. Needs `passkeys-auth-session`.

```kotlin
val session = AndroidWebAuthSession(activity)   // iOS: IosWebAuthSession(window)

val result = session.authenticate(
    url = "https://example.com/sign-in",
    redirect = WebAuthRedirect.CustomScheme("myapp"),   // page ends on myapp://...
)
```

`result` holds the redirect URL. Android needs Chrome 137+ and compileSdk 36.

### WebView (Android)

Showing your own web page in a `WebView`? One line lets it use passkeys.
Needs `passkeys-webview`.

```kotlin
webView.enablePasskeys()   // false if the WebView is too old
```

| Android — web sign-in | iOS — web sign-in | Android — WebView |
| :---: | :---: | :---: |
| <img src="art/screenshots/android-auth-session.png" alt="Sign-in page open in an Android Auth Tab" width="240"/> | <img src="art/screenshots/ios-auth-session.png" alt="Sign-in page open in an iOS web authentication session sheet" width="240"/> | <img src="art/screenshots/android-webview.png" alt="The same sign-in page inside the app's own WebView with passkeys enabled" width="240"/> |

### Sign in without a button

Show the passkey sheet only if this device already has a passkey:

```kotlin
passkeys.authenticate(PasskeyAuthenticationOptions(optionsJson, preferImmediatelyAvailableCredentials = true))
```

Or offer passkeys in the keyboard suggestions of the username field:

```kotlin
AndroidPasskeyClient(activity).authenticateWithAutofill(usernameView, options)   // Android 15+
IosPasskeyClient(window).authenticateWithAutofill(options)
```

### Keep passkeys in sync

Tell the user's passkey manager when a passkey was deleted or renamed on your
server, so it stops offering stale ones (Android 15+):

```kotlin
val signals = AndroidPasskeySignals(context)

signals.unknownCredential(rpId, credentialId)                         // passkey no longer exists
signals.allAcceptedCredentials(rpId, userId, acceptedCredentialIds)   // the full valid list
signals.currentUserDetails(rpId, userId, name, displayName)           // user was renamed
```

## Server (Relying Party)

For a Kotlin/JVM backend, `passkeys-server` is the matching server half. It wraps
[java-webauthn-server](https://github.com/Yubico/java-webauthn-server) behind a small,
explicit API and mints/verifies exactly the WebAuthn JSON the clients above produce.

```kotlin
implementation("io.github.androidpoet:passkeys-server:<version>")
```

```kotlin
val credentials = InMemoryPasskeyCredentialStore()      // bring your own database
val relyingParty = PasskeyRelyingParty(
    config = PasskeyServerConfig(
        rpId = "example.com",
        rpName = "Example",
        origins = setOf("https://example.com"),            // exact origins, port included
        userVerification = PasskeyUserVerification.PREFERRED, // REQUIRED is enforced server-side
    ),
    credentials = credentials,
    challenges = InMemoryPasskeyChallengeStore(),          // bring your own short-TTL store
)

routing {
    // The server decides which account a registration belongs to — never the
    // request body. Resolve it from your session, or use the sign-up policy below.
    passkeyRoutes(relyingParty, enrollment = newAccountsOnlyEnrollment(credentials))
}
```

Each ceremony is two calls — a `begin` that returns the options the client passes to
`create` / `authenticate`, and a `finish` that verifies the client's `rawJson`. Pending
ceremonies expire (`challengeTimeout`, 5 min by default) and are single-use. Storage is
bring-your-own via `PasskeyCredentialStore` / `PasskeyChallengeStore`; the in-memory
implementations are for demos and tests. Verified outcomes report whether user verification
happened and the credential's backup state. A runnable demo with a browser test page lives in
[`:sample:server`](sample/server/README.md) — `./gradlew :sample:server:run`.

Things the library leaves to you, on purpose: the signed-in session (bind the ceremony id to
it), CSRF protection and rate limiting on the routes, and — when verifying Android
registrations — listing the app's `android:apk-key-hash:<sha256>` origin alongside your web
origin.

For production storage, `JdbcPasskeyCredentialStore(dataSource)` and
`JdbcPasskeyChallengeStore(dataSource)` work on any JDBC database (call `createTableIfMissing()`
once, or create the tables in your migrations). For a "your passkeys" screen, mount the
management routes behind your own session:

```kotlin
passkeyManagementRoutes(relyingParty, currentUserHandle = { call -> call.sessions.get<UserSession>()?.userHandle })
// GET /passkeys/credentials · PATCH /passkeys/credentials/{id} {"name"} · DELETE /passkeys/credentials/{id}
```

### From the app

`passkeys-ktor` talks to those routes, so the app side is one call per ceremony:

```kotlin
val server = PasskeyServer(httpClient, "https://example.com/passkeys")

when (val result = server.signIn(passkeys)) {
    is PasskeyServerResult.Success -> showHome(result.value.username)
    is PasskeyServerResult.CeremonyFailure -> if (result.error !is PasskeyException.UserCanceled) showError()
    is PasskeyServerResult.ServerFailure -> showError(result.message)   // result.status: HTTP code, null if unreachable
}

server.register(passkeys, username = "ada", passkeyName = "Work laptop")
server.passkeys(); server.rename(credentialId, "Phone"); server.delete(credentialId)
```

For AutoFill, run the halves yourself: `beginSignIn()`, then `authenticateWithAutofill(pending.options)`,
then `finishSignIn(pending, response)`.

## Testing

`passkeys-testing` replaces the platform in your unit tests:

```kotlin
val passkeys = FakePasskeyClient()                    // succeeds with real-shaped responses
passkeys.authenticateResult = PasskeyResult.Failure(PasskeyException.UserCanceled())
viewModel.signIn()
assertEquals(1, passkeys.authenticateRequests.size)
```

On the JVM, `SoftwarePasskeyClient(origin = "https://example.com")` is a working software
authenticator: real ES256 keys, signatures your server verifies, and PRF. Use it to test your
backend end to end without a device.

## Sample

`:sample:composeApp` is one Compose Multiplatform app — the whole UI lives in `commonMain`,
each entry point is just `App()`. Supply your own domain via a `-P` flag:

```sh
./gradlew :sample:composeApp:installDebug -PpasskeysSampleRpId=your-domain.com   # Android
./gradlew :sample:composeApp:run -PpasskeysSampleRpId=your-domain.com            # macOS desktop
```

…or, so you don't repeat it every build, put it in `local.properties` (gitignored, keeps your
domain private):

```properties
passkeysSampleRpId=your-domain.com
passkeysSampleBundleId=com.your.app
```

A browser demo lives in `:sample:web`.

The sample's "Web sign-in" and WebView buttons open the demo sign-in page from the local
server. Start it with `./gradlew :sample:server:run`; on Android also forward the port with
`adb reverse tcp:8080 tcp:8080`.

By default the app makes its own options and nothing verifies the result. To run real
ceremonies against `:sample:server` instead, start the server with your relying party and
origins, and build the app with `passkeysSampleServerUrl`:

```sh
PASSKEYS_RP_ID=your-domain.com PASSKEYS_ORIGINS=android:apk-key-hash:<sha256> ./gradlew :sample:server:run
./gradlew :sample:composeApp:installDebug -PpasskeysSampleRpId=your-domain.com \
    -PpasskeysSampleServerUrl=http://localhost:8080/passkeys    # with adb reverse tcp:8080 tcp:8080
```

## Build & test

```sh
./gradlew :passkeys:allTests spotlessCheck detekt apiCheck
./gradlew :passkeys:assemble :passkeys:publishToMavenLocal
```

## Contributing

Issues and PRs are welcome. Before opening a PR, run the gates:

```sh
./gradlew spotlessApply detekt apiCheck
```

`apiCheck` guards the public API — if you change it intentionally, regenerate the
dump with `./gradlew apiDump` and commit it.

## Find this useful?

Give the repo a ⭐ — it helps others discover it.

## Find this repository useful? :heart:
Support it by joining __[stargazers](https://github.com/androidpoet/passkeys-kmp/stargazers)__ for this repository. :star: <br>
Also, __[follow me](https://github.com/androidpoet)__ on GitHub for my next creations! 🤩

## License

```
MIT License

Copyright (c) 2026 Ranbir Singh
```

See [LICENSE](LICENSE) for the full text.
