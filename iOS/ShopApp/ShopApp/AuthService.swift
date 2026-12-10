import Foundation
import AuthenticationServices
import CryptoKit
import UIKit
import Combine

/// OIDC Authorization Code + PKCE (S256) через системный браузер (ASWebAuthenticationSession).
/// Пароль пользователя приложение никогда не видит.
@MainActor
final class AuthService: NSObject, ObservableObject, ASWebAuthenticationPresentationContextProviding {
    @Published private(set) var isAuthenticated = false
    @Published var errorMessage: String?

    private var session: ASWebAuthenticationSession?
    private let accessKey = "access_token"
    private let refreshKey = "refresh_token"

    override init() {
        super.init()
        isAuthenticated = Keychain.load(accessKey) != nil
    }

    var accessToken: String? { Keychain.load(accessKey) }

    // MARK: Login

    func login() {
        let verifier = Self.randomString(64)
        let challenge = Self.sha256Base64URL(verifier)
        let state = Self.randomString(24)

        var c = URLComponents(url: Config.keycloakBase.appendingPathComponent("auth"), resolvingAgainstBaseURL: false)!
        c.queryItems = [
            .init(name: "client_id", value: Config.clientId),
            .init(name: "response_type", value: "code"),
            .init(name: "scope", value: "openid profile"),
            .init(name: "redirect_uri", value: Config.redirectURI),
            .init(name: "code_challenge", value: challenge),
            .init(name: "code_challenge_method", value: "S256"),
            .init(name: "state", value: state)
        ]

        let s = ASWebAuthenticationSession(url: c.url!, callbackURLScheme: Config.redirectScheme) { [weak self] url, error in
            Task { @MainActor in
                guard let self else { return }
                if let error {
                    self.errorMessage = error.localizedDescription
                    return
                }
                guard let url,
                      let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems,
                      items.first(where: { $0.name == "state" })?.value == state,
                      let code = items.first(where: { $0.name == "code" })?.value else {
                    self.errorMessage = "Некорректный ответ сервера авторизации"
                    return
                }
                await self.exchange(code: code, verifier: verifier)
            }
        }
        s.presentationContextProvider = self
        s.prefersEphemeralWebBrowserSession = true
        session = s
        s.start()
    }

    private func exchange(code: String, verifier: String) async {
        await tokenRequest([
            "grant_type": "authorization_code",
            "client_id": Config.clientId,
            "code": code,
            "redirect_uri": Config.redirectURI,
            "code_verifier": verifier
        ])
    }

    /// Обновление access-токена по refresh-токену. Возвращает true при успехе.
    func refresh() async -> Bool {
        guard let rt = Keychain.load(refreshKey) else { return false }
        await tokenRequest([
            "grant_type": "refresh_token",
            "client_id": Config.clientId,
            "refresh_token": rt
        ])
        return isAuthenticated
    }

    private func tokenRequest(_ params: [String: String]) async {
        var req = URLRequest(url: Config.keycloakBase.appendingPathComponent("token"))
        req.httpMethod = "POST"
        req.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        req.httpBody = params
            .map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")" }
            .joined(separator: "&").data(using: .utf8)
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            guard (resp as? HTTPURLResponse)?.statusCode == 200,
                  let t = try? JSONDecoder().decode(TokenResponse.self, from: data) else {
                logout()
                errorMessage = "Не удалось получить токен"
                return
            }
            Keychain.save(t.access_token, for: accessKey)
            if let r = t.refresh_token { Keychain.save(r, for: refreshKey) }
            isAuthenticated = true
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func logout() {
        Keychain.delete(accessKey)
        Keychain.delete(refreshKey)
        isAuthenticated = false
    }

    // MARK: Helpers

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { ($0 as? UIWindowScene)?.keyWindow }
            .first ?? ASPresentationAnchor()
    }

    private static func randomString(_ n: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: n)
        _ = SecRandomCopyBytes(kSecRandomDefault, n, &bytes)
        return Data(bytes).base64URL
    }

    private static func sha256Base64URL(_ s: String) -> String {
        Data(SHA256.hash(data: Data(s.utf8))).base64URL
    }
}

private struct TokenResponse: Decodable {
    let access_token: String
    let refresh_token: String?
}

private extension Data {
    var base64URL: String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
