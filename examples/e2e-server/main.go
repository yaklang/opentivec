package main

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	goredis "github.com/redis/go-redis/v9"
	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/collect"
	"github.com/yaklang/opentivec/fingerprint"
	"github.com/yaklang/opentivec/infer"
	"github.com/yaklang/opentivec/middleware"
	"github.com/yaklang/opentivec/store/memory"
	redisstore "github.com/yaklang/opentivec/store/redis"
	"github.com/yaklang/opentivec/telemetry"
)

func main() {
	addr := os.Getenv("OTV_ADDR")
	if addr == "" {
		addr = "127.0.0.1:18080"
	}
	secret := os.Getenv("OTV_SECRET")
	if secret == "" {
		secret = "opentivec-e2e-test-secret-0123456789"
	}

	var store opentivec.Store = memory.New()
	if redisAddr := strings.TrimSpace(os.Getenv("OTV_REDIS_ADDR")); redisAddr != "" {
		rdb := goredis.NewClient(&goredis.Options{Addr: redisAddr})
		if err := rdb.Ping(context.Background()).Err(); err != nil {
			log.Fatalf("redis ping %s: %v", redisAddr, err)
		}
		store = redisstore.New(rdb, redisstore.WithPrefix("otv-e2e:"))
		log.Printf("using redis store at %s", redisAddr)
	}

	busyAge := time.Hour
	if raw := strings.TrimSpace(os.Getenv("OTV_BUSY_DEVICE_AGE")); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			busyAge = d
		}
	}

	policy := opentivec.DefaultSpreadPolicy()
	policy.Edges["api_key"] = []string{opentivec.KindDevice, opentivec.KindIP}
	policy.Edges[opentivec.KindDevice] = append(policy.Edges[opentivec.KindDevice], "api_key")
	policy.LinkRules = append(policy.LinkRules, opentivec.LinkRule{
		From:     "api_key",
		To:       opentivec.KindDevice,
		TTL:      24 * time.Hour,
		BothWays: true,
	})

	fpProfile := fingerprint.DefaultBrowserProfile().WithFeatures(map[string]int{
		"xp": 3, // custom probe feature used in E2E
	})

	var sigMu sync.Mutex
	var signals []opentivec.Signal

	var telMu sync.Mutex
	var telEvents []telemetry.Event
	var fileLog *telemetry.JSONLWriter
	if logPath := strings.TrimSpace(os.Getenv("OTV_TELEMETRY_LOG")); logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			log.Fatalf("open telemetry log %s: %v", logPath, err)
		}
		fileLog = telemetry.NewJSONLWriter(f)
	}
	telSink := telemetry.SinkFunc(func(ctx context.Context, ev telemetry.Event) {
		telMu.Lock()
		telEvents = append(telEvents, ev)
		telMu.Unlock()
		if fileLog != nil {
			fileLog.Emit(ctx, ev)
		}
	})

	var loadedMatcher *infer.Matcher
	if modelPath := strings.TrimSpace(os.Getenv("OTV_MATCHER_MODEL")); modelPath != "" {
		m, err := infer.LoadMatcher(modelPath)
		if err != nil {
			log.Fatalf("load matcher model %s: %v", modelPath, err)
		}
		loadedMatcher = m
	} else {
		m, err := infer.NewMatcher(infer.MatcherModel{
			Version: infer.CurrentMatcherModelVersion,
			Profile: *fpProfile,
			Learned: false,
		})
		if err != nil {
			log.Fatalf("init default read-only matcher: %v", err)
		}
		loadedMatcher = m
	}

	cfg := opentivec.Config{
		Secret:               secret,
		Store:                store,
		PrivateIPsIndividual: true,
		Matcher:              loadedMatcher,
		Telemetry:            telSink,
		SpreadPolicy:         &policy,
		BusyEgressDeviceAge:  busyAge,
		EnableCadenceCheck:   true,
		JA4Resolver:          opentivec.JA4HeaderResolver("X-JA4"),
		ClientIPResolver: func(r *http.Request) string {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				return strings.TrimSpace(strings.Split(xff, ",")[0])
			}
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				return r.RemoteAddr
			}
			return host
		},
		SubjectResolver: func(r *http.Request) string {
			return strings.TrimSpace(r.Header.Get("X-Verified-User"))
		},
		TenantResolver: func(r *http.Request) string {
			return strings.TrimSpace(r.Header.Get("X-Tenant"))
		},
		IdentifierExtractors: []opentivec.IdentifierExtractor{
			func(r *http.Request) []opentivec.Identifier {
				key := strings.TrimSpace(r.Header.Get("X-API-Key"))
				if key == "" {
					return nil
				}
				d := opentivec.IdentityDigest(secret, "api_key", key)
				return []opentivec.Identifier{{Kind: "api_key", Digest: d, Label: d[:8]}}
			},
		},
		ExemptFunc: func(r *http.Request, d *opentivec.Decision) string {
			if tok := strings.TrimSpace(r.Header.Get("X-Exempt-Token")); tok == "internal-qa" {
				return tok
			}
			return ""
		},
		SignalHandler: func(_ context.Context, _ *http.Request, sig opentivec.Signal) {
			sigMu.Lock()
			signals = append(signals, sig)
			sigMu.Unlock()
		},
	}

	engine, err := opentivec.NewEngine(cfg)
	if err != nil {
		log.Fatal(err)
	}

	otv := middleware.New(engine)
	if pc, err := net.ListenPacket("udp", addr); err != nil {
		log.Printf("STUN disabled: %v", err)
	} else {
		go func() { log.Printf("STUN stopped: %v", collect.ServeSTUN(pc)) }()
		otv.STUNServer = addr
	}

	protected := http.NewServeMux()
	otv.Mount(protected)
	protected.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if d, ok := middleware.DecisionFromContext(r.Context()); ok {
			if d.Exempt {
				w.Header().Set("X-OTV-Exempt", d.ExemptReason)
			}
			if d.BusyEgress {
				w.Header().Set("X-OTV-Busy-Egress", "1")
			}
			if len(d.Signals) > 0 {
				w.Header().Set("X-OTV-Signals", strings.Join(d.Signals, ","))
			}
			w.Header().Set("X-OTV-Hits", strconv.Itoa(len(d.Hits)))
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>OpenTIVec E2E</title><script src="/otv/collector.js"></script></head><body><h1>OK</h1></body></html>`))
	})

	root := http.NewServeMux()
	// Optional secondary engine with LocalCopyEnabled=false to test client localStorage/IDB wipe.
	noCopyFalse := false
	noCopyCfg := cfg
	noCopyCfg.LocalCopyEnabled = &noCopyFalse
	noCopyEngine, err := opentivec.NewEngine(noCopyCfg)
	if err != nil {
		log.Fatal(err)
	}
	noCopyHandler := middleware.New(noCopyEngine)
	noCopyHandler.ScriptPath = "/otv-nocopy/collector.js"
	noCopyHandler.ReportPath = "/otv-nocopy/report"
	noCopyHandler.Mount(root)
	root.HandleFunc("/nocopy", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>NoCopy</title><script src="/otv-nocopy/collector.js"></script></head><body><h1>NoCopy</h1></body></html>`))
	})

	root.HandleFunc("/admin/bans", func(w http.ResponseWriter, r *http.Request) {
		scope := strings.TrimSpace(r.URL.Query().Get("scope"))
		if scope == "" {
			scope = opentivec.Owner(r.Host, "")
		}
		records, err := engine.ListBans(r.Context(), scope)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(records)
	})

	root.HandleFunc("/admin/ban", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			DeviceID    string `json:"device_id"`
			APIKey      string `json:"api_key"`
			IP          string `json:"ip"`
			Host        string `json:"host"`
			Tenant      string `json:"tenant"`
			TenantScope bool   `json:"tenant_scope"`
			Reason      string `json:"reason"`
			TTLSeconds  int    `json:"ttl_seconds"`
			BusyEgress  bool   `json:"busy_egress"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Host == "" {
			req.Host = r.Host
		}
		ttl := time.Duration(req.TTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = time.Hour
		}
		var ids []opentivec.Identifier
		if req.APIKey != "" {
			d := opentivec.IdentityDigest(secret, "api_key", req.APIKey)
			ids = append(ids, opentivec.Identifier{Kind: "api_key", Digest: d, Label: d[:8]})
		}
		if req.DeviceID != "" {
			d := opentivec.IdentityDigest(secret, opentivec.KindDevice, req.DeviceID)
			ids = append(ids, opentivec.Identifier{Kind: opentivec.KindDevice, Digest: d, Label: d[:8]})
		}
		if req.IP != "" {
			norm := opentivec.ClientNetwork(req.IP)
			d := opentivec.IdentityDigest(secret, opentivec.KindIP, norm)
			ids = append(ids, opentivec.Identifier{Kind: opentivec.KindIP, Digest: d, Label: norm})
		}
		entityID, err := engine.BanIdentifiers(r.Context(), opentivec.Ban{
			Host:        req.Host,
			Tenant:      req.Tenant,
			TenantScope: req.TenantScope,
			Source:      "admin",
			Reason:      req.Reason,
		}, ids, req.BusyEgress, req.BusyEgress, ttl)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"entity_id": entityID})
	})

	root.HandleFunc("/admin/lift", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			EntityID string `json:"entity_id"`
			Host     string `json:"host"`
			Scope    string `json:"scope"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		scope := strings.TrimSpace(req.Scope)
		if scope == "" {
			if req.Host == "" {
				req.Host = r.Host
			}
			scope = opentivec.Owner(req.Host, "")
		}
		if err := engine.LiftEntity(r.Context(), scope, req.EntityID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	root.HandleFunc("/admin/signals", func(w http.ResponseWriter, r *http.Request) {
		sigMu.Lock()
		out := append([]opentivec.Signal(nil), signals...)
		sigMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})

	root.HandleFunc("/admin/telemetry", func(w http.ResponseWriter, r *http.Request) {
		telMu.Lock()
		events := append([]telemetry.Event(nil), telEvents...)
		telMu.Unlock()
		kinds := make(map[string]int, 3)
		for _, ev := range events {
			kinds[string(ev.Kind)]++
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"count":           len(events),
			"kinds":           kinds,
			"matcher_learned": loadedMatcher.Learned(),
			"events":          events,
		})
	})

	root.Handle("/", otv.Middleware(protected))

	log.Printf("opentivec e2e server listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, root))
}
