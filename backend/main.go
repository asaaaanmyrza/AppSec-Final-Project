package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- Конфигурация (из переменных окружения, секретов в коде нет) ----------

var (
	issuer   = env("OIDC_ISSUER", "http://localhost:8080/realms/shop")
	jwksURL  = env("OIDC_JWKS_URL", "http://keycloak:8080/realms/shop/protocol/openid-connect/certs")
	audience = env("OIDC_AUDIENCE", "shop-ios")
	addr     = env("LISTEN_ADDR", ":8000")
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// ---------- Модели и in-memory данные ----------

type Product struct {
	ID          int     `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Price       float64 `json:"price"`
}

type Review struct {
	ProductID int    `json:"productId"`
	Author    string `json:"author"`
	Text      string `json:"text"`
}

type BasketItem struct {
	ProductID int `json:"productId"`
	Qty       int `json:"qty"`
}

var (
	products = []Product{
		{1, "Apple Juice", "Свежевыжатый яблочный сок, 1 л", 1.99},
		{2, "Orange Juice", "Апельсиновый сок, 1 л", 2.49},
		{3, "Carrot Juice", "Морковный сок, 1 л", 2.99},
		{4, "Melon Bomb", "Дынный коктейль, 0.5 л", 3.49},
		{5, "Lemon Mint", "Лимонад с мятой, 0.5 л", 1.79},
	}
	mu      sync.Mutex
	reviews = []Review{}
	baskets = map[string]map[int]int{} // sub -> productID -> qty
)

// ---------- JWT (RS256) проверка по JWKS Keycloak ----------

type claims struct {
	Sub   string `json:"sub"`
	Iss   string `json:"iss"`
	Aud   any    `json:"aud"`
	Azp   string `json:"azp"`
	Exp   int64  `json:"exp"`
	Nbf   int64  `json:"nbf"`
	Name  string `json:"preferred_username"`
	Realm struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
}

var (
	keyMu    sync.RWMutex
	keys     = map[string]*rsa.PublicKey{}
	keysTime time.Time
)

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func refreshKeys() error {
	c := http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(jwksURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&set); err != nil {
		return err
	}
	m := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		nb, e1 := b64(k.N)
		eb, e2 := b64(k.E)
		if e1 != nil || e2 != nil {
			continue
		}
		m[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: int(new(big.Int).SetBytes(eb).Int64())}
	}
	keyMu.Lock()
	keys, keysTime = m, time.Now()
	keyMu.Unlock()
	return nil
}

func getKey(kid string) (*rsa.PublicKey, error) {
	keyMu.RLock()
	k, ok := keys[kid]
	stale := time.Since(keysTime) > 10*time.Minute
	keyMu.RUnlock()
	if ok && !stale {
		return k, nil
	}
	if err := refreshKeys(); err != nil {
		return nil, err
	}
	keyMu.RLock()
	defer keyMu.RUnlock()
	if k, ok = keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown kid")
}

func verify(token string) (*claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("bad token")
	}
	hb, err := b64(parts[0])
	if err != nil {
		return nil, err
	}
	var h struct{ Alg, Kid string }
	if json.Unmarshal(hb, &h) != nil || h.Alg != "RS256" { // жёстко только RS256 (защита от alg=none/HS256)
		return nil, errors.New("bad alg")
	}
	key, err := getKey(h.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := b64(parts[2])
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return nil, errors.New("bad signature")
	}
	pb, err := b64(parts[1])
	if err != nil {
		return nil, err
	}
	var c claims
	if err := json.Unmarshal(pb, &c); err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	if c.Exp < now || (c.Nbf != 0 && c.Nbf > now+30) {
		return nil, errors.New("expired")
	}
	if c.Iss != issuer {
		return nil, errors.New("bad issuer")
	}
	if c.Azp != audience && !audHas(c.Aud, audience) {
		return nil, errors.New("bad audience")
	}
	return &c, nil
}

func audHas(a any, want string) bool {
	switch v := a.(type) {
	case string:
		return v == want
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

// ---------- Middleware ----------

type ctxKey struct{}

func auth(role string, next func(http.ResponseWriter, *http.Request, *claims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.HasPrefix(h, "Bearer ") {
			httpErr(w, 401, "unauthorized")
			return
		}
		c, err := verify(strings.TrimPrefix(h, "Bearer "))
		if err != nil {
			authFails.Add(1)
			log.Printf("audit auth_fail ip=%q err=%q", r.RemoteAddr, err.Error()) // #nosec G706 -- values are quoted with %q, no log injection
			httpErr(w, 401, "unauthorized")
			return
		}
		if role != "" {
			ok := false
			for _, x := range c.Realm.Roles {
				if x == role {
					ok = true
				}
			}
			if !ok {
				forbiddens.Add(1)
				log.Printf("audit forbidden sub=%q path=%q", c.Sub, r.URL.Path) // #nosec G706 -- values are quoted with %q, no log injection
				httpErr(w, 403, "forbidden")
				return
			}
		}
		next(w, r, c)
	}
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, code: http.StatusOK}
		next.ServeHTTP(rec, r)
		dur := time.Since(start)
		observe(r.Pattern, rec.code, dur)                                                          // r.Pattern заполняет ServeMux (Go 1.23+)
		log.Printf("access method=%q path=%q code=%d dur=%s", r.Method, r.URL.Path, rec.code, dur) // #nosec G706 -- values are quoted with %q, no log injection
	})
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ---------- Обработчики ----------

func main() {
	setupLogFile()
	startMetricsServer()
	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})

	// Каталог публичный, поиск безопасный (обычная фильтрация, без SQL/eval)
	mux.HandleFunc("GET /api/products", func(w http.ResponseWriter, r *http.Request) {
		q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
		if len(q) > 64 {
			httpErr(w, 400, "query too long")
			return
		}
		out := []Product{}
		for _, p := range products {
			if q == "" || strings.Contains(strings.ToLower(p.Name), q) {
				out = append(out, p)
			}
		}
		writeJSON(w, 200, out)
	})

	mux.HandleFunc("GET /api/products/{id}/reviews", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil {
			httpErr(w, 400, "bad id")
			return
		}
		mu.Lock()
		defer mu.Unlock()
		out := []Review{}
		for _, rv := range reviews {
			if rv.ProductID == id {
				out = append(out, rv)
			}
		}
		writeJSON(w, 200, out)
	})

	mux.HandleFunc("POST /api/products/{id}/reviews", auth("customer", func(w http.ResponseWriter, r *http.Request, c *claims) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil || id < 1 || id > len(products) {
			httpErr(w, 400, "bad id")
			return
		}
		var in struct {
			Text string `json:"text"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil || len(in.Text) == 0 || len(in.Text) > 500 {
			httpErr(w, 400, "bad review")
			return
		}
		mu.Lock()
		reviews = append(reviews, Review{ProductID: id, Author: c.Name, Text: in.Text}) // автор берётся из токена, не из тела
		mu.Unlock()
		writeJSON(w, 201, map[string]string{"status": "created"})
	}))

	// Корзина: изолирована по sub из токена (защита от IDOR)
	mux.HandleFunc("GET /api/basket", auth("customer", func(w http.ResponseWriter, r *http.Request, c *claims) {
		mu.Lock()
		defer mu.Unlock()
		out := []BasketItem{}
		for pid, q := range baskets[c.Sub] {
			out = append(out, BasketItem{pid, q})
		}
		writeJSON(w, 200, out)
	}))

	mux.HandleFunc("POST /api/basket", auth("customer", func(w http.ResponseWriter, r *http.Request, c *claims) {
		var in BasketItem
		if json.NewDecoder(r.Body).Decode(&in) != nil || in.ProductID < 1 || in.ProductID > len(products) || in.Qty < 1 || in.Qty > 20 {
			httpErr(w, 400, "bad item")
			return
		}
		mu.Lock()
		if baskets[c.Sub] == nil {
			baskets[c.Sub] = map[int]int{}
		}
		baskets[c.Sub][in.ProductID] += in.Qty
		mu.Unlock()
		writeJSON(w, 200, map[string]string{"status": "added"})
	}))

	mux.HandleFunc("POST /api/checkout", auth("customer", func(w http.ResponseWriter, r *http.Request, c *claims) {
		mu.Lock()
		defer mu.Unlock()
		total := 0.0
		for pid, q := range baskets[c.Sub] {
			total += products[pid-1].Price * float64(q) // цена берётся на сервере, не от клиента
		}
		delete(baskets, c.Sub)
		checkoutsOK.Add(1)
		log.Printf("audit checkout sub=%q total=%.2f", c.Sub, total) // #nosec G706 -- values are quoted with %q, no log injection
		writeJSON(w, 200, map[string]float64{"total": total})
	}))

	// Админ-эндпоинт для демонстрации RBAC
	mux.HandleFunc("GET /api/admin/stats", auth("admin", func(w http.ResponseWriter, r *http.Request, c *claims) {
		mu.Lock()
		defer mu.Unlock()
		writeJSON(w, 200, map[string]int{"reviews": len(reviews), "baskets": len(baskets)})
	}))

	srv := &http.Server{
		Addr:              addr,
		Handler:           secure(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}
