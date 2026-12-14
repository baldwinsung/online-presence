<p align="center">
  <img src="screenshots/banner.png" alt="onlinePresence: Who registered it, who hosts it, what certificate it serves." width="100%">
</p>

<p align="center">
  <a href="https://github.com/baldwinsung/online-presence/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/baldwinsung/online-presence/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-00ADD8?logo=go&logoColor=white">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-server-6f42c1">
  <img alt="REST API" src="https://img.shields.io/badge/REST-API-1f6feb">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-8957e5"></a>
</p>

Look up the online presence of a domain: **who registered it, who hosts it, and
what TLS certificate it serves**, and who holds an IP address and how to reach
their abuse desk. One small Go binary (no database, no state)
that offers the same lookups three ways, plus a thin command-line client:

| Mode | Command | For |
|---|---|---|
| Command line | `onlinepresence example.com` | People: a readable report from a server (the hosted one by default) |
| MCP over stdio | `onlinepresence-server mcp` | Claude Code, Claude Desktop and other local MCP clients |
| MCP over HTTP | `onlinepresence-server serve-mcp` | Remote MCP clients, behind a reverse proxy |
| REST API | `onlinepresence-server serve` (default) | Scripts and `curl` |

<img src="screenshots/online-presence.png" width="480" alt="onlinepresence example.com">

## Hosted

A public instance runs at **`https://mcp.baldwinsung.com/onlinepresence`**
(MCP over HTTP): 50 free tool calls per IP, then a free personal token from
[mcp.baldwinsung.com](https://mcp.baldwinsung.com).

```bash
claude mcp add --transport http onlinepresence https://mcp.baldwinsung.com/onlinepresence
```

## Install

```bash
go install github.com/baldwinsung/online-presence/cmd/onlinepresence-server@latest   # server
go install github.com/baldwinsung/online-presence/cmd/onlinepresence@latest          # CLI
```

or build from a checkout:

```bash
go build -o bin/ ./cmd/...
```

Go 1.26 or newer. The binary is static with `CGO_ENABLED=0`.

## Command line

`onlinepresence` is a thin client: it makes one MCP call to a server
(`online_presence` for a domain, `ip_info` for IP addresses) and prints the
report. It does no lookups itself.

```bash
onlinepresence google.com                                  # hosted instance
onlinepresence -json google.com                            # raw JSON
onlinepresence 8.8.8.8 1.1.1.1                             # IP holder + abuse contacts
onlinepresence -server http://127.0.0.1:8090/ google.com   # your own serve-mcp
```

| Variable | Meaning |
|---|---|
| `ONLINEPRESENCE_URL` | MCP endpoint, default `https://mcp.baldwinsung.com/onlinepresence` (same as `-server`) |
| `ONLINEPRESENCE_TOKEN` | Personal token for the hosted instance, sent as `Authorization: Bearer` |

It honours `HTTPS_PROXY`. For DNS records, network type and blocklists, call
the `dns_records`, `ip_type` and `ip_blocklists` tools from an MCP client.

## MCP tools

<img src="screenshots/online-presence-mcp.png" width="480" alt="ip_info MCP call for 8.8.8.8 (abridged)">

| Tool | Returns |
|---|---|
| `lookup` | Everything for one target. A domain or URL gets registration, DNS + SPF/DMARC, hosting provider, certificate, and the type and blocklist status of its IP; an IP address gets `ip_info`, `ip_type` and (IPv4) `ip_blocklists`. Sections run in parallel and each reports its own error |
| `online_presence` | Registration, hosting provider and certificate in one call |
| `domain_registration` | Registrar, created, last-changed and expiry dates, EPP status codes (`transfer_locked`, `pending_transfer`, `on_hold`) and delegated name servers (RDAP, falling back to port-43 WHOIS) |
| `hosting_provider` | The domain's A record and who holds that IP block (IP RDAP). Behind a CDN this is the CDN |
| `ssl_certificate` | Subject, issuer, validity, days remaining and SANs of the certificate on port 443 (not validated, so expired or self-signed certificates are still reported) |
| `ip_info` | Who holds an IP address (IPv4 or IPv6), from the regional registry's RDAP record: network name, CIDR, country, holder, and abuse, NOC and technical contacts; plus the network that routes it (origin ASN, AS name, announced prefix, from Team Cymru) and its reverse DNS. Up to 20 addresses per call |
| `ip_type` | What kind of network an address is on (`cloud_or_hosting`, `cdn_or_proxy`, `satellite`, `mobile_carrier`, `isp`, `residential`, `tor_exit`, `unknown`), the signals behind the guess (known ASN, AS name, reverse DNS, the Tor Project's exit list), whether it is likely a shared pool (CGNAT), and whether it is safe to allowlist. Best effort: commercial VPNs usually show as `cloud_or_hosting` |
| `ip_blocklists` | Whether an IPv4 address is on Spamhaus ZEN, SpamCop, PSBL, Mailspike, UCEPROTECT L1 and DroneBL. Uses the system resolver; a list that refuses the query (Spamhaus refuses public resolvers) is reported under `not_checked`, never as clean |
| `dns_records` | A, AAAA, CNAME, NS, MX, TXT, CAA and SOA (DNS-over-HTTPS, `DOH_URL`, default Google) plus an SPF/DMARC check with plain-language issues |
| `my_public_ip` | Local (stdio) and non-public HTTP: the server's own public egress IP. Public HTTP: the caller's IP, from `MCP_CALLER_IP_HEADER` (tool hidden if unset) |

### Local (stdio)

```bash
claude mcp add --scope user onlinepresence -- /path/to/onlinepresence-server mcp
```

### Remote (Streamable HTTP)

`serve-mcp` speaks MCP's Streamable HTTP transport. It's meant to sit behind a
reverse proxy that terminates TLS and handles authentication and rate limits.

```bash
MCP_PUBLIC=1 onlinepresence-server serve-mcp      # listens on 127.0.0.1:8090
```

| Variable | Default | Meaning |
|---|---|---|
| `MCP_LISTEN_ADDR` | `127.0.0.1:8090` | Listen address |
| `MCP_PUBLIC` | off | `1` for an internet-facing server: `my_public_ip` reports the caller (see next row) instead of the server, and refuses outbound connections to private, loopback, link-local and other reserved addresses, so a domain that resolves to `10.0.0.1` or `127.0.0.1` can't make the server probe its own network. Needs direct egress (a proxy on a private IP is refused too) |
| `MCP_CALLER_IP_HEADER` | unset | Header holding the caller's IP, set by the gateway in front (e.g. `X-MCP-Caller-IP`). Trusted as is, so set it only when the gateway is the server's sole client. Unset in public mode = no `my_public_ip` |
| `MCP_ALLOWED_ORIGINS` | none | Comma-separated browser `Origin` values to accept. Other `Origin`s get 403; requests without one (non-browser clients) are accepted |

Behaviour:
- `POST /` only, one JSON response per request; `GET` and `DELETE` get 405 (no
  SSE stream, no sessions). `GET /healthz` for probes.
- Notifications get `202 Accepted`. Batches are refused, bodies are capped at
  64 KiB, and an unsupported `MCP-Protocol-Version` header gets 400.
- Successful results are cached for 10 minutes; errors aren't. At most 8
  lookups run at once; a call that can't start within 5 s gets a "server busy"
  tool error.

## REST API

```bash
LISTEN_ADDR=:8000 onlinepresence-server serve     # default :8080
curl -X PUT http://localhost:8000/domainwhois_registrar/google.com
"MarkMonitor Inc."
```

Every endpoint is `PUT /<endpoint>/<domain>` and returns JSON (errors are
`{"error": "..."}`). `GET /health` for probes.

| Endpoint | Returns |
|---|---|
| `domainwhois_registrar` | Registrar name |
| `domainwhois_created` | Registration date |
| `domainwhois_expires` | Expiry date |
| `hostingprovider` | Holder of the IP block the domain's first A record is in |
| `sslcertificate_subject` | Certificate subject (`CN=...`) |
| `sslcertificate_issuer` | Certificate issuer (`O=...`) |
| `sslcertificate_notbefore` | Valid from |
| `sslcertificate_notafter` | Valid until |
| `sslcertificate_san` | Subject Alternative Names, sorted |

Dates are HTTP dates, e.g. `"Thu, 14 Sep 2028 04:00:00 GMT"`.

## Docker

```bash
docker build -t onlinepresence .
docker run --rm -p 8080:8080 onlinepresence                       # REST
docker run --rm -p 8090:8090 -e MCP_LISTEN_ADDR=0.0.0.0:8090 -e MCP_PUBLIC=1 \
  onlinepresence serve-mcp                                        # MCP over HTTP
```

## How it works

- **Registration:** RDAP first (IANA bootstrap, HTTPS), port-43 WHOIS
  ([likexian/whois](https://github.com/likexian/whois) +
  [whois-parser](https://github.com/likexian/whois-parser)) if RDAP has no answer.
- **Hosting:** the Go resolver for the A record, then an RDAP query for the IP
  (`rdap.arin.net`, which redirects to the right regional registry); the first
  entity's name is reported.
- **Certificate:** a TLS handshake on port 443 without verification, so the
  certificate is reported whatever its state.
- **Proxies:** works behind an HTTP forward proxy. RDAP honours `HTTPS_PROXY`,
  and the certificate fetch tunnels with `CONNECT` (`NO_PROXY` respected).
- Domains are validated before any lookup.

## Development

```bash
go vet ./...
go test -race ./...     # tests use fake lookups, no network needed
```

The server is one package, `cmd/onlinepresence-server/`; the CLI is
`cmd/onlinepresence/` (stdlib only, one file):

| File | What |
|---|---|
| `main.go` | Commands, REST API, the `lookups` interface tests fake |
| `egress.go` | RDAP domain lookups, proxy-aware TLS dial |
| `mcp.go` | MCP tools and JSON-RPC dispatch (no SDK), stdio transport |
| `ipinfo.go` | `ip_info`: IP RDAP record, contacts, bulk lookups |
| `mcphttp.go` | Streamable HTTP transport, result cache, public-mode address guard |

## Credits

[Li Kexian](https://github.com/likexian) for `whois` and `whois-parser`.

## License

[MIT](LICENSE)
