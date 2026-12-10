import SwiftUI

// MARK: - Каталог

struct ProductListView: View {
    @EnvironmentObject var auth: AuthService
    @State private var products: [Product] = []
    @State private var search = ""
    @State private var error: String?

    var body: some View {
        List(products) { p in
            NavigationLink(value: p) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(p.name).font(.headline)
                    Text(p.description).font(.subheadline).foregroundStyle(.secondary)
                    Text(p.price, format: .currency(code: "USD")).font(.callout)
                }
            }
        }
        .navigationTitle("Juice Shop")
        .navigationDestination(for: Product.self) { ProductDetailView(product: $0) }
        .searchable(text: $search)
        .onSubmit(of: .search) { Task { await load() } }
        .task { await load() }
        .alert("Ошибка", isPresented: .constant(error != nil)) {
            Button("OK") { error = nil }
        } message: { Text(error ?? "") }
    }

    private func load() async {
        do { products = try await APIClient(auth: auth).products(search: search) }
        catch { self.error = error.localizedDescription }
    }
}

// MARK: - Карточка товара + отзывы

struct ProductDetailView: View {
    @EnvironmentObject var auth: AuthService
    let product: Product
    @State private var reviews: [Review] = []
    @State private var newReview = ""
    @State private var message: String?

    var body: some View {
        List {
            Section {
                Text(product.description)
                Text(product.price, format: .currency(code: "USD"))
                Button("В корзину") {
                    Task { await run { try await APIClient(auth: auth).addToBasket(productId: product.id) } ; message = "Добавлено" }
                }
                .disabled(!auth.isAuthenticated)
            }
            Section("Отзывы") {
                ForEach(reviews) { r in
                    VStack(alignment: .leading) {
                        Text(r.author).font(.caption).foregroundStyle(.secondary)
                        // Text(...) выводит строку как обычный текст: никакой интерпретации HTML/JS (защита от XSS)
                        Text(r.text)
                    }
                }
                if auth.isAuthenticated {
                    TextField("Ваш отзыв", text: $newReview, axis: .vertical)
                    Button("Отправить") {
                        Task {
                            await run { try await APIClient(auth: auth).addReview(productId: product.id, text: newReview) }
                            newReview = ""
                            await loadReviews()
                        }
                    }
                    .disabled(newReview.trimmingCharacters(in: .whitespaces).isEmpty || newReview.count > 500)
                } else {
                    Text("Войдите, чтобы оставить отзыв").foregroundStyle(.secondary)
                }
            }
        }
        .navigationTitle(product.name)
        .task { await loadReviews() }
        .alert(message ?? "", isPresented: .constant(message != nil)) {
            Button("OK") { message = nil }
        }
    }

    private func loadReviews() async {
        reviews = (try? await APIClient(auth: auth).reviews(productId: product.id)) ?? []
    }

    private func run(_ op: () async throws -> Void) async {
        do { try await op() } catch { message = error.localizedDescription }
    }
}

// MARK: - Корзина

struct BasketView: View {
    @EnvironmentObject var auth: AuthService
    @State private var items: [BasketItem] = []
    @State private var message: String?

    var body: some View {
        Group {
            if !auth.isAuthenticated {
                ContentUnavailableView("Нужен вход", systemImage: "lock", description: Text("Войдите на вкладке «Аккаунт»"))
            } else {
                List {
                    ForEach(items) { Text("Товар #\($0.productId) × \($0.qty)") }
                    if !items.isEmpty {
                        Button("Оформить заказ") { Task { await checkout() } }
                    }
                }
            }
        }
        .navigationTitle("Корзина")
        .task(id: auth.isAuthenticated) { await load() }
        .alert(message ?? "", isPresented: .constant(message != nil)) {
            Button("OK") { message = nil }
        }
    }

    private func load() async {
        guard auth.isAuthenticated else { items = []; return }
        items = (try? await APIClient(auth: auth).basket()) ?? []
    }

    private func checkout() async {
        do {
            let r = try await APIClient(auth: auth).checkout()
            message = "Заказ оформлен. Итого: \(r.total)"
            items = []
        } catch { message = error.localizedDescription }
    }
}

// MARK: - Аккаунт

struct AccountView: View {
    @EnvironmentObject var auth: AuthService

    var body: some View {
        VStack(spacing: 16) {
            if auth.isAuthenticated {
                Text("Вы вошли").font(.headline)
                Button("Выйти", role: .destructive) { auth.logout() }
            } else {
                Text("Вход через Keycloak").font(.headline)
                Button("Войти") { auth.login() }.buttonStyle(.borderedProminent)
            }
            if let e = auth.errorMessage { Text(e).foregroundStyle(.red).font(.footnote) }
        }
        .padding()
        .navigationTitle("Аккаунт")
    }
}
