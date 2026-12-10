import Foundation

struct Product: Codable, Identifiable, Hashable {
    let id: Int
    let name: String
    let description: String
    let price: Double
}

struct Review: Codable, Identifiable {
    var id: String { "\(productId)-\(author)-\(text)" }
    let productId: Int
    let author: String
    let text: String
}

struct BasketItem: Codable, Identifiable {
    var id: Int { productId }
    let productId: Int
    let qty: Int
}

struct CheckoutResult: Codable {
    let total: Double
}
