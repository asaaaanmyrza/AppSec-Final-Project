import Foundation

enum Config {
    // В симуляторе localhost доступен напрямую. Для реального устройства замените на IP/домен (с HTTPS).
    static let keycloakBase = URL(string: "http://localhost:8080/realms/shop/protocol/openid-connect")!
    static let apiBase = URL(string: "http://localhost:8000")!
    static let clientId = "shop-ios"
    static let redirectScheme = "shopapp"
    static let redirectURI = "shopapp://callback"
}
