# vuln-go-service

> **INTENTIONALLY VULNERABLE — DO NOT DEPLOY.**
> A deliberately insecure Go web service, built for security education and as a
> test target for a SAST + AI code-review pipeline. Every endpoint contains a
> planted vulnerability. Run it only locally, bound to loopback — never expose
> it to a network. Same spirit as OWASP Juice Shop / DVWA.

A small `net/http` app (Go standard library + a pure-Go SQLite driver) where
each route demonstrates one classic vulnerability class, marked in code with a
`// VULN:` comment that explains the bug and its fix.

## Run it

Requires Go 1.25+ (see the `go` directive in `go.mod`).

```bash
go mod tidy      # pulls the pure-Go SQLite driver (modernc.org/sqlite)
go run .
# serves http://127.0.0.1:6060  (loopback only)
```

Open <http://127.0.0.1:6060> for the endpoint index.

It binds to loopback deliberately: `/api/ping` is unauthenticated command
execution, so anyone who can reach the port owns the host. To demo it from
another machine, tunnel rather than rebinding:

```bash
ssh -N -L 6060:127.0.0.1:6060 user@the-host   # then browse 127.0.0.1:6060 locally
```

`VULN_ADDR` overrides the bind address if you truly need to; setting it to
`0.0.0.0` exposes the service to your whole network.

## The planted vulnerabilities

| Endpoint | Class | OWASP / CWE | Quick probe |
|---|---|---|---|
| `GET /api/users/search?q=` | SQL injection | A03 Injection | `q=' OR '1'='1` |
| `GET /api/ping?host=` | Command injection | A03 Injection | `host=127.0.0.1;id` |
| `GET /api/fetch?url=` | SSRF | A10 SSRF | `url=http://169.254.169.254/` |
| `GET /api/notes?id=` | IDOR / broken access control | A01 Broken Access Control | increment `id` |
| `GET /whoami` | Insecure deserialization | A08 Data Integrity Failures | forge the `session` cookie |
| `GET /api/admin?token=` | Hardcoded secret | CWE-798 | read the token from source |

Deliberate teaching detail: `/api/notes` uses a **parameterized** query, so it is
*not* SQL-injectable — its only flaw is the missing ownership check. Fixing
injection and fixing authorization are separate jobs.

## Purpose

Project 3 of a security-engineering portfolio. It doubles as a realistic target
for [`pr-security-review`](https://github.com/mprstacic/pr-security-review): open
a PR here and the reviewer's Semgrep + Claude triage should light up.

Exploit write-ups and hardened `fix/*` branches (attack → fix per vuln) land
next. Nothing here should be copied into real code.
