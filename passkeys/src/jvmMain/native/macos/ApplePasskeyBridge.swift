// ApplePasskeyBridge.swift — native macOS passkey ceremony for the JVM desktop client.
//
// Mirrors the Kotlin/Native `ApplePasskeyClient` (appleMain) but is callable from
// the JVM via JNI. Exposes plain C functions (see `@_cdecl`) that the
// `jni_bridge.c` shim registers as JNI native methods:
//
//   char* passkeyCreate(const char* requestJson, int64_t windowHandle)
//   char* passkeyAuthenticate(const char* requestJson, int64_t windowHandle)
//   void  passkeyFreeString(char* ptr)
//   bool  passkeyUserVerifyingAvailable(void)
//
// The `prf` extension is supported on macOS 15+ (as in the Kotlin/Native
// client); any other extension, or `prf` on an older macOS, is refused up
// front by the Kotlin side rather than silently dropped.
//
// Each ceremony function runs the `ASAuthorizationController` flow synchronously
// (blocks the calling JNI thread on a semaphore while the controller runs on the
// main queue) and returns a heap-allocated C string the caller must free with
// `passkeyFreeString`. The returned string is always JSON: on success the
// standard WebAuthn credential JSON, on failure `{"__error__":{...}}`.

import AppKit
import AuthenticationServices
import CryptoKit
import Foundation
import LocalAuthentication

// MARK: - Base64URL helpers

private func base64UrlDecode(_ string: String) -> Data? {
    var s = string.replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    let pad = s.count % 4
    if pad != 0 { s += String(repeating: "=", count: 4 - pad) }
    return Data(base64Encoded: s)
}

private func base64UrlEncode(_ data: Data) -> String {
    data.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

// MARK: - JSON helpers

private func jsonString(_ object: Any) -> String {
    guard let data = try? JSONSerialization.data(withJSONObject: object),
          let str = String(data: data, encoding: .utf8) else {
        return "{\"__error__\":{\"code\":\"serialize\",\"message\":\"failed to serialize response\"}}"
    }
    return str
}

private func errorJson(code: String, message: String) -> String {
    jsonString(["__error__": ["code": code, "message": message]])
}

private func cString(_ string: String) -> UnsafeMutablePointer<CChar> {
    strdup(string)!
}

// MARK: - PRF extension (macOS 15+)

// The `{first, second?}` PRF input values from WebAuthn JSON.
private func prfSalts(_ values: Any?) -> (Data, Data?)? {
    guard let values = values as? [String: Any],
          let firstStr = values["first"] as? String,
          let first = base64UrlDecode(firstStr) else { return nil }
    return (first, (values["second"] as? String).flatMap(base64UrlDecode))
}

private func symmetricKeyData(_ key: SymmetricKey) -> Data {
    key.withUnsafeBytes { Data($0) }
}

@available(macOS 15.0, *)
private func prfResults(first: SymmetricKey?, second: SymmetricKey?) -> [String: Any]? {
    guard let first else { return nil }
    var results: [String: Any] = ["first": base64UrlEncode(symmetricKeyData(first))]
    if let second { results["second"] = base64UrlEncode(symmetricKeyData(second)) }
    return results
}

// MARK: - Capabilities

// Whether the user can authenticate as the device owner (a login password or
// Touch ID is set up), which macOS passkeys require.
@_cdecl("passkeyUserVerifyingAvailable")
public func passkeyUserVerifyingAvailable() -> Bool {
    LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
}

// MARK: - Presentation anchor

private final class AnchorProvider: NSObject, ASAuthorizationControllerPresentationContextProviding {
    let window: NSWindow
    init(window: NSWindow) { self.window = window }
    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        window
    }
}

// Resolve an NSWindow from a Compose `windowHandle` (NSWindow pointer as Long).
// Falls back to the app's key/first window, or a transient borderless window so
// the ceremony still has an anchor when called from a headless context.
private func resolveWindow(_ handle: Int64) -> NSWindow {
    if handle != 0, let raw = UnsafeRawPointer(bitPattern: Int(handle)) {
        let obj = Unmanaged<AnyObject>.fromOpaque(raw).takeUnretainedValue()
        if let window = obj as? NSWindow { return window }
    }
    if let key = NSApp?.keyWindow ?? NSApp?.windows.first { return key }
    let window = NSWindow(
        contentRect: NSRect(x: 0, y: 0, width: 1, height: 1),
        styleMask: [.borderless],
        backing: .buffered,
        defer: false
    )
    window.makeKeyAndOrderFront(nil)
    return window
}

// MARK: - Ceremony delegate

private final class CeremonyDelegate: NSObject, ASAuthorizationControllerDelegate {
    private let completion: (Result<ASAuthorization, Error>) -> Void
    init(completion: @escaping (Result<ASAuthorization, Error>) -> Void) {
        self.completion = completion
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        completion(.success(authorization))
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        completion(.failure(error))
    }
}

// Keeps the controller + delegate + anchor alive for the duration of the flow.
private var liveControllers: [ObjectIdentifier: (ASAuthorizationController, CeremonyDelegate, AnchorProvider)] = [:]

private func runController(
    _ build: @escaping () -> ASAuthorizationRequest,
    windowHandle: Int64,
    map: @escaping (ASAuthorization) -> String
) -> String {
    let semaphore = DispatchSemaphore(value: 0)
    var output = errorJson(code: "unknown", message: "ceremony did not complete")

    DispatchQueue.main.async {
        let request = build()
        let controller = ASAuthorizationController(authorizationRequests: [request])
        let delegate = CeremonyDelegate { result in
            switch result {
            case .success(let authorization):
                output = map(authorization)
            case .failure(let error):
                let ns = error as NSError
                output = errorJson(
                    code: "\(ns.domain):\(ns.code)",
                    message: ns.localizedDescription
                )
            }
            liveControllers[ObjectIdentifier(controller)] = nil
            semaphore.signal()
        }
        let anchor = AnchorProvider(window: resolveWindow(windowHandle))
        controller.delegate = delegate
        controller.presentationContextProvider = anchor
        liveControllers[ObjectIdentifier(controller)] = (controller, delegate, anchor)
        controller.performRequests()
    }

    semaphore.wait()
    return output
}

// MARK: - Registration

@_cdecl("passkeyCreate")
public func passkeyCreate(_ requestJson: UnsafePointer<CChar>, _ windowHandle: Int64) -> UnsafeMutablePointer<CChar> {
    let json = String(cString: requestJson)
    guard let data = json.data(using: .utf8),
          let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        return cString(errorJson(code: "parse", message: "invalid registration options JSON"))
    }
    guard let rp = root["rp"] as? [String: Any], let rpId = rp["id"] as? String else {
        return cString(errorJson(code: "parse", message: "missing rp.id"))
    }
    guard let challengeStr = root["challenge"] as? String, let challenge = base64UrlDecode(challengeStr) else {
        return cString(errorJson(code: "parse", message: "missing or invalid challenge"))
    }
    guard let user = root["user"] as? [String: Any],
          let userName = user["name"] as? String,
          let userIdStr = user["id"] as? String,
          let userId = base64UrlDecode(userIdStr) else {
        return cString(errorJson(code: "parse", message: "missing or invalid user"))
    }
    let attestation = root["attestation"] as? String
    let userVerification = (root["authenticatorSelection"] as? [String: Any])?["userVerification"] as? String
    let excludeCredentials = ((root["excludeCredentials"] as? [[String: Any]]) ?? []).compactMap { entry -> Data? in
        guard let idStr = entry["id"] as? String else { return nil }
        return base64UrlDecode(idStr)
    }
    if !excludeCredentials.isEmpty, #unavailable(macOS 13.5) {
        return cString(errorJson(code: "unsupported", message: "excludeCredentials requires macOS 13.5 or newer"))
    }
    let prfInput = (root["extensions"] as? [String: Any])?["prf"] as? [String: Any]
    if prfInput != nil, #unavailable(macOS 15.0) {
        return cString(errorJson(code: "unsupported", message: "the prf extension requires macOS 15 or newer"))
    }

    let result = runController({
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let request = provider.createCredentialRegistrationRequest(
            challenge: challenge,
            name: userName,
            userID: userId
        )
        if let attestation { request.attestationPreference = ASAuthorizationPublicKeyCredentialAttestationKind(rawValue: attestation) }
        if let userVerification { request.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreference(rawValue: userVerification) }
        if !excludeCredentials.isEmpty, #available(macOS 13.5, *) {
            request.excludedCredentials = excludeCredentials.map { ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0) }
        }
        if let prfInput, #available(macOS 15.0, *) {
            if let (first, second) = prfSalts(prfInput["eval"]) {
                request.prf = .inputValues(.init(saltInput1: first, saltInput2: second))
            } else {
                request.prf = .checkForSupport
            }
        }
        return request
    }, windowHandle: windowHandle) { authorization in
        guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration else {
            return errorJson(code: "credential", message: "unexpected registration credential type")
        }
        let rawId = credential.credentialID
        var response: [String: Any] = [
            "clientDataJSON": base64UrlEncode(credential.rawClientDataJSON)
        ]
        if let attObj = credential.rawAttestationObject {
            response["attestationObject"] = base64UrlEncode(attObj)
        }
        var extensionResults: [String: Any] = [:]
        if prfInput != nil, #available(macOS 15.0, *), let prf = credential.prf {
            var output: [String: Any] = ["enabled": prf.isSupported]
            if let results = prfResults(first: prf.first, second: prf.second) { output["results"] = results }
            extensionResults["prf"] = output
        }
        let payload: [String: Any] = [
            "id": base64UrlEncode(rawId),
            "rawId": base64UrlEncode(rawId),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": response,
            "clientExtensionResults": extensionResults
        ]
        return jsonString(payload)
    }
    return cString(result)
}

// MARK: - Assertion

@_cdecl("passkeyAuthenticate")
public func passkeyAuthenticate(_ requestJson: UnsafePointer<CChar>, _ windowHandle: Int64) -> UnsafeMutablePointer<CChar> {
    let json = String(cString: requestJson)
    guard let data = json.data(using: .utf8),
          let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        return cString(errorJson(code: "parse", message: "invalid authentication options JSON"))
    }
    guard let rpId = root["rpId"] as? String else {
        return cString(errorJson(code: "parse", message: "missing rpId"))
    }
    guard let challengeStr = root["challenge"] as? String, let challenge = base64UrlDecode(challengeStr) else {
        return cString(errorJson(code: "parse", message: "missing or invalid challenge"))
    }
    let userVerification = root["userVerification"] as? String
    let allowCredentials = (root["allowCredentials"] as? [[String: Any]]) ?? []
    let prfInput = (root["extensions"] as? [String: Any])?["prf"] as? [String: Any]
    let prfGlobal = prfSalts(prfInput?["eval"])
    var prfPerCredential: [Data: (Data, Data?)] = [:]
    for (idStr, values) in (prfInput?["evalByCredential"] as? [String: Any]) ?? [:] {
        if let id = base64UrlDecode(idStr), let salts = prfSalts(values) { prfPerCredential[id] = salts }
    }
    let prfRequested = prfGlobal != nil || !prfPerCredential.isEmpty
    if prfRequested, #unavailable(macOS 15.0) {
        return cString(errorJson(code: "unsupported", message: "the prf extension requires macOS 15 or newer"))
    }

    let result = runController({
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let request = provider.createCredentialAssertionRequest(challenge: challenge)
        request.allowedCredentials = allowCredentials.compactMap { entry in
            guard let idStr = entry["id"] as? String, let id = base64UrlDecode(idStr) else { return nil }
            return ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: id)
        }
        if let userVerification { request.userVerificationPreference = ASAuthorizationPublicKeyCredentialUserVerificationPreference(rawValue: userVerification) }
        if prfRequested, #available(macOS 15.0, *) {
            if prfPerCredential.isEmpty, let (first, second) = prfGlobal {
                request.prf = .inputValues(.init(saltInput1: first, saltInput2: second))
            } else {
                var perCredential: [Data: ASAuthorizationPublicKeyCredentialPRFAssertionInput.InputValues] = [:]
                for (id, salts) in prfPerCredential { perCredential[id] = .init(saltInput1: salts.0, saltInput2: salts.1) }
                // A credential without its own entry falls back to `eval`.
                if let (first, second) = prfGlobal {
                    for entry in request.allowedCredentials where perCredential[entry.credentialID] == nil {
                        perCredential[entry.credentialID] = .init(saltInput1: first, saltInput2: second)
                    }
                }
                request.prf = .perCredentialInputValues(perCredential)
            }
        }
        return request
    }, windowHandle: windowHandle) { authorization in
        guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion else {
            return errorJson(code: "credential", message: "unexpected assertion credential type")
        }
        let rawId = credential.credentialID
        let response: [String: Any] = [
            "clientDataJSON": base64UrlEncode(credential.rawClientDataJSON),
            "authenticatorData": base64UrlEncode(credential.rawAuthenticatorData),
            "signature": base64UrlEncode(credential.signature),
            "userHandle": base64UrlEncode(credential.userID)
        ]
        var extensionResults: [String: Any] = [:]
        if prfRequested, #available(macOS 15.0, *), let prf = credential.prf,
           let results = prfResults(first: prf.first, second: prf.second) {
            extensionResults["prf"] = ["results": results]
        }
        let payload: [String: Any] = [
            "id": base64UrlEncode(rawId),
            "rawId": base64UrlEncode(rawId),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": response,
            "clientExtensionResults": extensionResults
        ]
        return jsonString(payload)
    }
    return cString(result)
}

@_cdecl("passkeyFreeString")
public func passkeyFreeString(_ ptr: UnsafeMutablePointer<CChar>?) {
    free(ptr)
}
