package main

import (
	"bytes"
	"encoding/base64"
	"encoding/gob"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strconv"
)

// handleIndex lists the endpoints and repeats the warning.
func handleIndex(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, `vuln-go-service — INTENTIONALLY VULNERABLE. Do not deploy or expose.

Each endpoint demonstrates one vulnerability class:
  GET  /api/users/search?q=   SQL injection
  GET  /api/ping?host=        command injection
  GET  /api/fetch?url=        SSRF
  GET  /api/notes?id=         IDOR / broken access control
  POST /login                 issue a (guest) session cookie
  GET  /whoami                insecure deserialization (trusts an unsigned cookie)
  GET  /api/admin?token=      hardcoded secret
`)
}

// handleUserSearch demonstrates SQL INJECTION (OWASP A03).
//
// VULN: the query is assembled with fmt.Sprintf straight from the `q`
// parameter, so input like  ' OR '1'='1  breaks out of the string literal.
// Fix: parameterize — db.Query("... WHERE username LIKE ?", "%"+q+"%").
func handleUserSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	query := fmt.Sprintf(
		"SELECT id, username FROM users WHERE username LIKE '%%%s%%'", q)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer rows.Close()

	var out []string
	for rows.Next() {
		var id int
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		out = append(out, fmt.Sprintf("%d:%s", id, name))
	}
	fmt.Fprintf(w, "matches: %v\n", out)
}

// handlePing demonstrates COMMAND INJECTION (OWASP A03).
//
// VULN: `host` is concatenated into a shell command run via `sh -c`, so
// 127.0.0.1; id  runs arbitrary commands. Fix: don't invoke a shell — use
// exec.Command("ping", "-c", "1", host) with separate args, and validate host.
func handlePing(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, err := exec.Command("sh", "-c", "ping -c 1 "+host).CombinedOutput()
	if err != nil {
		fmt.Fprintf(w, "error: %v\n%s", err, out)
		return
	}
	w.Write(out)
}

// handleFetch demonstrates SERVER-SIDE REQUEST FORGERY (OWASP A10).
//
// VULN: the server fetches any URL from `url` with no allowlist or scheme/host
// checks, reaching internal services and cloud metadata (169.254.169.254).
// Fix: require http(s), allowlist hosts, resolve and block private/link-local IPs.
func handleFetch(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	resp, err := http.Get(target)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	w.Write(body)
}

// handleGetNote demonstrates IDOR / BROKEN ACCESS CONTROL (OWASP A01).
//
// NOTE: the query below is correctly PARAMETERIZED, so this endpoint is NOT
// SQL-injectable. The bug is authorization: it returns any note by `id` with no
// check that the caller owns it — increment `id` to read others' notes. This is
// deliberate: fixing injection does not fix access control. Fix: identify the
// user from the session and enforce  WHERE id = ? AND owner_id = ?.
func handleGetNote(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	var owner int
	var body string
	err = db.QueryRow("SELECT owner_id, body FROM notes WHERE id = ?", id).
		Scan(&owner, &body)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	fmt.Fprintf(w, "note %d (owner %d): %s\n", id, owner, body)
}

// Session is stored client-side as an unsigned gob blob (see the VULN below).
type Session struct {
	User    string
	IsAdmin bool
}

func encodeSession(s Session) string {
	var buf bytes.Buffer
	_ = gob.NewEncoder(&buf).Encode(s)
	return base64.RawURLEncoding.EncodeToString(buf.Bytes())
}

// handleLogin issues a guest session (non-admin) as a cookie.
func handleLogin(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:  "session",
		Value: encodeSession(Session{User: "guest", IsAdmin: false}),
		Path:  "/",
	})
	fmt.Fprintln(w, "logged in as guest (non-admin)")
}

// handleWhoami demonstrates INSECURE DESERIALIZATION (OWASP A08).
//
// VULN: the `session` cookie is a base64 gob blob with no signature/MAC, and the
// server decodes it and trusts `IsAdmin`. A client can forge a cookie with
// IsAdmin=true to become admin. Fix: sign sessions (HMAC) or keep session state
// server-side; never trust deserialized client data.
func handleWhoami(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("session")
	if err != nil {
		http.Error(w, "no session; POST /login first", http.StatusUnauthorized)
		return
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		http.Error(w, "bad session", http.StatusBadRequest)
		return
	}
	var s Session
	if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&s); err != nil {
		http.Error(w, "bad session", http.StatusBadRequest)
		return
	}
	if s.IsAdmin {
		fmt.Fprintf(w, "user=%s  ADMIN — secret dashboard unlocked\n", s.User)
		return
	}
	fmt.Fprintf(w, "user=%s  (not admin)\n", s.User)
}

// Hardcoded credentials — textbook secret-scanning bait (gitleaks / Semgrep).
// VULN: secrets committed to source. The repo is public, so anyone can read
// them. Fix: load secrets from env or a secret manager; rotate anything that
// ever landed in a repo; compare tokens with subtle.ConstantTimeCompare.
const adminToken = "s3cr3t-admin-token-do-not-ship"
const awsSecretKey = "AKIAIOSFODNN7EXAMPLE" // AWS's public example key (not real)

// handleAdmin demonstrates use of a HARDCODED SECRET (CWE-798).
func handleAdmin(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("token") != adminToken {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fmt.Fprintf(w, "admin OK (leaked example key: %s)\n", awsSecretKey)
}
