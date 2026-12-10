package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Метрики в текстовом формате Prometheus, только стандартная библиотека.
// Отдаются на отдельном порту (METRICS_ADDR), который не публикуется наружу.

type reqKey struct {
	route string
	code  int
}

var (
	metricsMu   sync.Mutex
	reqCount    = map[reqKey]uint64{}
	durSum      float64
	durCount    uint64
	authFails   atomic.Uint64
	forbiddens  atomic.Uint64
	checkoutsOK atomic.Uint64
)

func observe(route string, code int, d time.Duration) {
	if route == "" {
		route = "unmatched" // 404 и мусорные пути не должны плодить метки
	}
	metricsMu.Lock()
	reqCount[reqKey{route, code}]++
	durSum += d.Seconds()
	durCount++
	metricsMu.Unlock()
}

type statusRecorder struct {
	http.ResponseWriter
	code int
}

func (s *statusRecorder) WriteHeader(c int) {
	s.code = c
	s.ResponseWriter.WriteHeader(c)
}

func metricsHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	metricsMu.Lock()
	keys := make([]reqKey, 0, len(reqCount))
	for k := range reqCount {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].route != keys[j].route {
			return keys[i].route < keys[j].route
		}
		return keys[i].code < keys[j].code
	})
	fmt.Fprintln(w, "# HELP shop_http_requests_total HTTP requests by route and status code")
	fmt.Fprintln(w, "# TYPE shop_http_requests_total counter")
	for _, k := range keys {
		fmt.Fprintf(w, "shop_http_requests_total{route=%q,code=\"%d\"} %d\n", k.route, k.code, reqCount[k])
	}
	fmt.Fprintln(w, "# TYPE shop_http_request_duration_seconds_sum counter")
	fmt.Fprintf(w, "shop_http_request_duration_seconds_sum %g\n", durSum)
	fmt.Fprintln(w, "# TYPE shop_http_request_duration_seconds_count counter")
	fmt.Fprintf(w, "shop_http_request_duration_seconds_count %d\n", durCount)
	metricsMu.Unlock()
	fmt.Fprintln(w, "# HELP shop_auth_failures_total Rejected tokens (401 with a bad token)")
	fmt.Fprintln(w, "# TYPE shop_auth_failures_total counter")
	fmt.Fprintf(w, "shop_auth_failures_total %d\n", authFails.Load())
	fmt.Fprintln(w, "# HELP shop_forbidden_total Role check failures (403)")
	fmt.Fprintln(w, "# TYPE shop_forbidden_total counter")
	fmt.Fprintf(w, "shop_forbidden_total %d\n", forbiddens.Load())
	fmt.Fprintln(w, "# HELP shop_checkouts_total Completed checkouts")
	fmt.Fprintln(w, "# TYPE shop_checkouts_total counter")
	fmt.Fprintf(w, "shop_checkouts_total %d\n", checkoutsOK.Load())
}

func startMetricsServer() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", metricsHandler)
	srv := &http.Server{
		Addr:              env("METRICS_ADDR", ":9100"),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
	}
	go func() { log.Printf("metrics on %s", srv.Addr); log.Println(srv.ListenAndServe()) }()
}

// Пишем логи и в stdout, и в файл (его читает Promtail). Нет файла: остаётся только stdout.
func setupLogFile() {
	path := os.Getenv("LOG_FILE")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640) // #nosec G304 -- path from trusted env
	if err != nil {
		log.Printf("log file disabled: %v", err)
		return
	}
	log.SetOutput(io.MultiWriter(os.Stdout, f))
}
