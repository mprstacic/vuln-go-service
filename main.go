package main

import (
	"database/sql"
	"log"
	"net/http"
	"os"

	_ "modernc.org/sqlite"
)

// db is the shared in-memory database. INTENTIONALLY VULNERABLE demo app.
var db *sql.DB

func main() {
	var err error
	db, err = sql.Open("sqlite", ":memory:")
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	// An in-memory SQLite database lives inside a single connection. Pin the
	// pool to one connection so every request sees the same seeded data.
	// (A real service would point at a file or a database server instead.)
	db.SetMaxOpenConns(1)
	defer db.Close()

	if err := seed(db); err != nil {
		log.Fatalf("seed db: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/users/search", handleUserSearch) // SQL injection
	mux.HandleFunc("GET /api/ping", handlePing)               // command injection
	mux.HandleFunc("GET /api/fetch", handleFetch)             // SSRF
	mux.HandleFunc("GET /api/notes", handleGetNote)           // IDOR / broken access control
	mux.HandleFunc("POST /login", handleLogin)                // issues a guest session
	mux.HandleFunc("GET /whoami", handleWhoami)               // insecure deserialization
	mux.HandleFunc("GET /api/admin", handleAdmin)             // hardcoded secret
	mux.HandleFunc("GET /", handleIndex)

	// Bind to loopback only: this app is deliberately exploitable (see
	// handlePing — unauthenticated RCE) and must not be reachable from the
	// network. To reach it from another machine, tunnel instead of rebinding:
	//   ssh -N -L 6060:127.0.0.1:6060 user@this-host
	// VULN_ADDR overrides the bind for the rare case where a tunnel is not an
	// option. Setting it to 0.0.0.0 hands every host on the LAN a root-ish shell.
	addr := os.Getenv("VULN_ADDR")
	if addr == "" {
		addr = "127.0.0.1:6060"
	}
	log.Printf("vuln-go-service on http://%s  — INTENTIONALLY VULNERABLE, do not expose", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}
