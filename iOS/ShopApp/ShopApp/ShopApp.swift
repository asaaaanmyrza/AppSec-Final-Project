import SwiftUI

@main
struct ShopApp: App {
    @StateObject private var auth = AuthService()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(auth)
        }
    }
}

struct RootView: View {
    @EnvironmentObject var auth: AuthService

    var body: some View {
        TabView {
            NavigationStack { ProductListView() }
                .tabItem { Label("Магазин", systemImage: "cup.and.saucer") }
            NavigationStack { BasketView() }
                .tabItem { Label("Корзина", systemImage: "cart") }
            NavigationStack { AccountView() }
                .tabItem { Label("Аккаунт", systemImage: "person") }
        }
    }
}
