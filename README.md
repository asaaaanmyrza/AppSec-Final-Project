# Juice Shop на SwiftUI: безопасный жизненный цикл (Secure Lifecycle)

Состав репозитория:

| Путь | Что это |
|---|---|
| `ios/ShopApp/` | SwiftUI-клиент (каталог, отзывы, корзина, вход через Keycloak по OIDC + PKCE, токены в Keychain) |
| `backend/` | Один `main.go` (только stdlib), собирается в Docker (multi-stage, distroless, non-root) |
| `keycloak/realm-export.json` | Realm `shop`: роли `customer`/`admin`, публичный клиент `shop-ios` с PKCE S256, защита от брутфорса |
| `docker-compose.yml` | Keycloak + backend, порты только на 127.0.0.1, read-only FS, `cap_drop: ALL` |
| `.github/workflows/security.yml` | Каркас CI/CD: gitleaks, SAST, SCA, DAST |

Запуск: `cp .env.example .env && docker compose up --build`, затем собрать приложение по `ios/README-xcode.md`.

Важно: бэкенд сделан безопасным по умолчанию (без намеренных уязвимостей, как в настоящем Juice Shop), потому что в финале нужно доказать защиту. Для показа «взлома» см. раздел 8.

---

## Как подключить остальные требования финала

### 1. Архитектура и модель угроз (критерий 1, 20%)
Нарисуйте DFD: iOS-приложение → (OIDC) Keycloak; iOS → API (Bearer JWT); API → Keycloak JWKS. Границы доверия: устройство / интернет / серверная сеть. Дальше STRIDE по каждому потоку. Заготовка риск-модели (вероятность × влияние, 1-5), уже привязанная к коду:

| Угроза | Где в коде | Мера | Риск |
|---|---|---|---|
| Кража токена с устройства | `Keychain.swift` | Keychain, `ThisDeviceOnly`, короткий TTL (300 с) | 8 |
| Перехват auth code | `AuthService.swift` | PKCE S256, `state`, ephemeral-сессия | 6 |
| Подделка JWT (alg=none/HS256) | `main.go: verify` | Только RS256, проверка `iss`/`aud`/`exp` | 10 |
| IDOR корзины | `main.go: baskets[c.Sub]` | Ключ только из токена | 9 |
| Подмена цены на клиенте | `/api/checkout` | Цена считается на сервере | 9 |
| Эскалация роли | `auth("admin", ...)` | Роли из подписанного токена | 8 |
| XSS/инъекции в отзывах | `Text(r.text)`, лимит 500 | Вывод как plain-text, валидация | 6 |
| DoS / большие тела | `MaxBytesReader`, таймауты | Лимиты на сервере; WAF rate-limit | 6 |
| Брутфорс логина | Keycloak | `bruteForceProtected` | 6 |
| Утечка секретов в git | CI | gitleaks | 8 |

Таблица рисков со скорами пойдёт на слайд 3 финала.

### 2. Defensive coding и окружение разработчика (20%)
- Защищённые ветки: PR обязателен, минимум 1 ревьюер, зелёный CI, подписанные коммиты.
- `CODEOWNERS` для `backend/` и `keycloak/`; шаблон PR с чек-листом (секреты, authz, валидация ввода).
- pre-commit: `gitleaks`, `gofmt`, `go vet`. SwiftLint для iOS.
- IDE и AI-агент: см. раздел 6.
- Описание процесса ревью оформите в `docs/DEVELOPER_GUIDE.md`, на слайд 4 нужна схема: commit → pre-commit → PR → CI-гейты → ревью → merge → сборка образа → деплой.

### 3. DevSecOps-пайплайн (30%)
Файл `.github/workflows/security.yml` уже содержит гейты:
- Секреты: gitleaks (по всей истории).
- SAST: Semgrep + gosec (для Swift добавьте Semgrep с правилами `p/swift`).
- SCA: Trivy fs (зависимости, секреты, misconfig) и скан образа.
- DAST: OWASP ZAP по поднятому стеку. Для ZAP добавьте `openapi.yaml` с описанием API и подставьте его в `target`.
- Quality gate: любой HIGH/CRITICAL валит пайплайн; merge запрещён без зелёных проверок.

Для миделя/эндтерма покажите 2 примера: PR с намеренно плохим кодом (упал гейт) и исправленный PR (прошёл).

### 4. Реестр приложений и политики (слайд 2)
Реестр: `shop-ios` (клиент), `shopapi` (бэкенд), `keycloak` (IdP), далее WAF/Vault/мониторинг. Критичные политики: PKCE обязателен, токены только в Keychain, TLS везде в проде, роли только из токена, секреты не в git, запрет `latest`-образов, non-root контейнеры.

### 5. Runtime-защита (30%)
- **Идентичность:** Keycloak уже подключён. Для прода: HTTPS, MFA для `admin`, отключить саморегистрацию, `start` вместо `start-dev`, Postgres вместо in-memory БД Keycloak.
- **Секреты:** добавьте в compose сервис `hashicorp/vault`; админ-пароль Keycloak и прочие значения читайте из Vault (AppRole/agent) вместо `.env`.
- **WAF:** поставьте перед бэкендом `owasp/modsecurity-crs:nginx` (reverse proxy на `backend:8000`), включите CRS и rate-limit; закройте прямой порт 8000.
- **Инфраструктура:** read-only FS, `cap_drop`, `no-new-privileges` уже заданы; добавьте отдельные docker-сети (frontend/backend), лимиты CPU/RAM, Trivy-скан образов.
- **Мониторинг:** бэкенд пишет в stdout строки `access`, `audit auth_fail`, `audit forbidden`, `audit checkout`. Добавьте Loki + Promtail (или Filebeat) для логов, Prometheus + Grafana для метрик (у Keycloak включён `/metrics`), алерты на всплеск `auth_fail` и 403. Дашборд Grafana нужен для показа №1.
- **Incident management:** Alertmanager → Telegram/почта + файл `docs/INCIDENT_RESPONSE.md` (роли, severity, шаги, постмортем).

### 6. Безопасность AI-агента (слайд 5)
Если вы пишете код с помощью ИИ-агента: запускать только в песочнице или контейнере без доступа к `~/.ssh` и облачным ключам; в `.claudeignore`/аналоге исключить `.env`; запретить агенту опасные команды (`rm -rf`, `curl | sh`) через allow/deny-списки; человек всегда ревьюит diff; защита от prompt injection (не давать агенту выполнять инструкции из внешних файлов/issue без проверки); ограниченные токены Git. Для показа №3 подготовьте файл-приманку с вредной инструкцией и покажите, что агент не выполняет её/требует подтверждения.

### 7. Что показывать на защите
1. Запущенный проект и дашборд мониторинга с живыми событиями.
2. Один PR с пайплайном и ревью.
3. Две попытки взлома: веб (например, подделанный JWT с `alg=none`, обращение к чужой корзине, `admin/stats` под `customer`, ZAP-отчёт) и атака на AI-агента (prompt injection).

### 8. Ограничения этой заготовки
- Код написан без возможности запустить Xcode и Keycloak в среде разработки. Бэкенд проверен: `go vet` и сборка проходят. Swift-код и realm-файл не компилировались и не запускались, возможны мелкие правки при первой сборке.
- Данные в бэкенде хранятся в памяти (после перезапуска пропадают). Для оценки по «Infrastructure security» добавьте Postgres.
- Ссылки на actions (`@master`) в CI лучше закрепить на версии или SHA.
