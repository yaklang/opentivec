package main

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/yaklang/opentivec"
	"github.com/yaklang/opentivec/middleware"
	"github.com/yaklang/opentivec/store/memory"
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

	engine, err := opentivec.NewEngine(opentivec.Config{
		Secret:               secret,
		Store:                memory.New(),
		PrivateIPsIndividual: true,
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
	})
	if err != nil {
		log.Fatal(err)
	}

	otv := middleware.New(engine)

	protected := http.NewServeMux()
	otv.Mount(protected)
	protected.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>OpenTIVec E2E</title><script src="/otv/collector.js"></script></head><body><h1>OK</h1></body></html>`))
	})

	root := http.NewServeMux()
	root.HandleFunc("/admin/ban", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			DeviceID   string `json:"device_id"`
			IP         string `json:"ip"`
			Host       string `json:"host"`
			Reason     string `json:"reason"`
			TTLSeconds int    `json:"ttl_seconds"`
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
			Host:   req.Host,
			Source: "admin",
			Reason: req.Reason,
		}, ids, false, false, ttl)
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
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Host == "" {
			req.Host = r.Host
		}
		if err := engine.LiftEntity(r.Context(), opentivec.SiteScope(req.Host), req.EntityID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	root.Handle("/", otv.Middleware(protected))

	log.Printf("opentivec e2e server listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, root))
}
