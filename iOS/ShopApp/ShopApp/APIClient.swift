import Foundation

enum APIError: LocalizedError {
    case unauthorized, server(Int), invalid

    var errorDescription: String? {
        switch self {
        case .unauthorized: return "Требуется вход"
        case .server(let c): return "Ошибка сервера (\(c))"
        case .invalid: return "Некорректный ответ"
        }
    }
}

@MainActor
final class APIClient {
    private let auth: AuthService
    init(auth: AuthService) { self.auth = auth }

    private func request<T: Decodable>(_ method: String, _ path: String, query: [URLQueryItem] = [],
                                       body: (some Encodable)? = Optional<String>.none,
                                       authorized: Bool = true, retry: Bool = true) async throws -> T {
        var comps = URLComponents(url: Config.apiBase.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        if !query.isEmpty { comps.queryItems = query }
        var req = URLRequest(url: comps.url!)
        req.httpMethod = method
        if let body {
            req.httpBody = try JSONEncoder().encode(body)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        if authorized, let t = auth.accessToken {
            req.setValue("Bearer \(t)", forHTTPHeaderField: "Authorization")
        }
        let (data, resp) = try await URLSession.shared.data(for: req)
        guard let http = resp as? HTTPURLResponse else { throw APIError.invalid }
        if http.statusCode == 401 && authorized {
            if retry, await auth.refresh() {
                return try await request(method, path, query: query, body: body, authorized: authorized, retry: false)
            }
            auth.logout()
            throw APIError.unauthorized
        }
        guard (200..<300).contains(http.statusCode) else { throw APIError.server(http.statusCode) }
        return try JSONDecoder().decode(T.self, from: data)
    }

    func products(search: String) async throws -> [Product] {
        try await request("GET", "api/products",
                          query: search.isEmpty ? [] : [.init(name: "q", value: search)],
                          authorized: false)
    }

    func reviews(productId: Int) async throws -> [Review] {
        try await request("GET", "api/products/\(productId)/reviews", authorized: false)
    }

    func addReview(productId: Int, text: String) async throws {
        let _: [String: String] = try await request("POST", "api/products/\(productId)/reviews", body: ["text": text])
    }

    func basket() async throws -> [BasketItem] {
        try await request("GET", "api/basket")
    }

    func addToBasket(productId: Int, qty: Int = 1) async throws {
        let _: [String: String] = try await request("POST", "api/basket", body: BasketItem(productId: productId, qty: qty))
    }

    func checkout() async throws -> CheckoutResult {
        try await request("POST", "api/checkout", body: Optional<String>.none)
    }
}
