package main

// DNS lookups over DNS-over-HTTPS (JSON API). HTTPS means they work behind
// an HTTP forward proxy and go through http.DefaultClient, so the public
// mode's outbound address guard covers them like every other HTTP call.
// Used by dns_records, and by ip_info / ip_type for reverse DNS and the
// Team Cymru IP-to-ASN mapping.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// dohURL is a DNS-over-HTTPS JSON endpoint (Google's by default; Cloudflare's
// https://cloudflare-dns.com/dns-query speaks the same format). DOH_URL
// overrides it.
var dohURL = func() string {
	if u := os.Getenv("DOH_URL"); u != "" {
		return u
	}
	return "https://dns.google/resolve"
}()

var dnsTypes = map[string]int{
	"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257,
}

// dnsRR is one answer record. Data is the record in presentation format,
// except TXT, which is unquoted (its strings joined).
type dnsRR struct {
	Name string
	Type int
	TTL  int
	Data string
}

// dnsAnswer is a DoH reply: Status is the DNS RCODE (0 NOERROR, 2 SERVFAIL,
// 3 NXDOMAIN).
type dnsAnswer struct {
	Status  int
	Answers []dnsRR
}

// of returns the data of the answers of type qtype (skipping the CNAMEs a
// resolver includes when it followed one).
func (a dnsAnswer) of(qtype string) []string {
	var out []string
	for _, rr := range a.Answers {
		if rr.Type == dnsTypes[qtype] {
			out = append(out, rr.Data)
		}
	}
	return out
}

func dohQuery(ctx context.Context, name, qtype string) (dnsAnswer, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	u := dohURL + "?name=" + url.QueryEscape(name) + "&type=" + url.QueryEscape(qtype)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return dnsAnswer{}, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return dnsAnswer{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return dnsAnswer{}, fmt.Errorf("dns %s %s: %s", qtype, name, resp.Status)
	}
	var r struct {
		Status int `json:"Status"`
		Answer []struct {
			Name string `json:"name"`
			Type int    `json:"type"`
			TTL  int    `json:"TTL"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return dnsAnswer{}, fmt.Errorf("dns %s %s: %w", qtype, name, err)
	}
	out := dnsAnswer{Status: r.Status}
	for _, a := range r.Answer {
		d := a.Data
		if a.Type == dnsTypes["TXT"] {
			d = unquoteTXT(d)
		}
		out.Answers = append(out.Answers, dnsRR{Name: strings.TrimSuffix(a.Name, "."), Type: a.Type, TTL: a.TTL, Data: d})
	}
	return out, nil
}

// unquoteTXT joins a TXT record's character-strings. Google's DoH returns
// them unquoted, Cloudflare's as `"a" "b"`.
func unquoteTXT(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, `"`) {
		return s
	}
	var b strings.Builder
	for s != "" {
		s = strings.TrimLeft(s, " ")
		if !strings.HasPrefix(s, `"`) {
			b.WriteString(s)
			break
		}
		end := 1
		for end < len(s) && s[end] != '"' {
			if s[end] == '\\' {
				end++
			}
			end++
		}
		if end >= len(s) {
			b.WriteString(s[1:])
			break
		}
		part := s[1:end]
		if u, err := strconv.Unquote(`"` + part + `"`); err == nil {
			part = u
		}
		b.WriteString(part)
		s = s[end+1:]
	}
	return b.String()
}

func dnsRcodeName(rcode int) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	}
	return "RCODE " + strconv.Itoa(rcode)
}

// reverseLabels is ip's reversed labels (octets, or IPv6 nibbles) without a
// zone, ready for ".in-addr.arpa", ".ip6.arpa", a DNSBL zone or Team Cymru.
func reverseLabels(ip net.IP) (labels string, v6 bool) {
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.%d", v4[3], v4[2], v4[1], v4[0]), false
	}
	ip = ip.To16()
	const hex = "0123456789abcdef"
	parts := make([]string, 0, 32)
	for i := len(ip) - 1; i >= 0; i-- {
		parts = append(parts, string(hex[ip[i]&0xf]), string(hex[ip[i]>>4]))
	}
	return strings.Join(parts, "."), true
}

func ptrQueryName(ip net.IP) string {
	l, v6 := reverseLabels(ip)
	if v6 {
		return l + ".ip6.arpa"
	}
	return l + ".in-addr.arpa"
}

// --- dns_records ---

// dnsRecords fetches the common record types of domain plus its DMARC
// record and checks the mail-authentication setup.
func dnsRecords(ctx context.Context, l lookups, d string) (map[string]any, error) {
	type q struct{ name, qtype, key string }
	qs := []q{
		{d, "A", "A"}, {d, "AAAA", "AAAA"}, {d, "CNAME", "CNAME"}, {d, "NS", "NS"}, {d, "MX", "MX"},
		{d, "TXT", "TXT"}, {d, "CAA", "CAA"}, {d, "SOA", "SOA"}, {"_dmarc." + d, "TXT", "DMARC"},
	}
	answers := make([]dnsAnswer, len(qs))
	errs := make([]error, len(qs))
	var wg sync.WaitGroup
	for i, x := range qs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i], errs[i] = l.dns(ctx, x.name, x.qtype)
		}()
	}
	wg.Wait()

	records := map[string]any{}
	qerrs := map[string]string{}
	got := map[string][]string{}
	for i, x := range qs {
		if errs[i] != nil {
			qerrs[x.key] = errs[i].Error()
			continue
		}
		a := answers[i]
		if a.Status != 0 && a.Status != 3 {
			qerrs[x.key] = dnsRcodeName(a.Status)
			continue
		}
		if x.key == "A" && a.Status == 3 {
			return map[string]any{"domain": d, "exists": false, "rcode": "NXDOMAIN", "resolver": dohURL}, nil
		}
		got[x.key] = a.of(x.qtype)
	}
	if len(qerrs) == len(qs) {
		return nil, fmt.Errorf("every DNS query failed, e.g. A: %s", qerrs["A"])
	}
	for _, k := range []string{"A", "AAAA", "CNAME", "NS", "TXT", "CAA"} {
		v := got[k]
		sort.Strings(v)
		records[k] = v
	}
	var mx []map[string]any
	for _, s := range got["MX"] {
		pref, host, _ := strings.Cut(s, " ")
		p, _ := strconv.Atoi(pref)
		mx = append(mx, map[string]any{"priority": p, "host": strings.TrimSuffix(host, ".")})
	}
	sort.Slice(mx, func(i, j int) bool { return mx[i]["priority"].(int) < mx[j]["priority"].(int) })
	records["MX"] = mx
	if soa := got["SOA"]; len(soa) > 0 {
		records["SOA"] = soa[0]
	} else {
		records["SOA"] = nil
	}

	out := map[string]any{
		"domain":   d,
		"exists":   true,
		"records":  records,
		"email":    mailAuth(got["MX"], got["TXT"], got["DMARC"]),
		"resolver": dohURL,
	}
	if len(qerrs) > 0 {
		out["errors"] = qerrs
	}
	return out, nil
}

// mailAuth checks SPF and DMARC. A domain with no MX still needs SPF -all
// and DMARC p=reject, or anyone can send mail as it.
func mailAuth(mx, txt, dmarcTXT []string) map[string]any {
	var issues []string
	var spfs []string
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			spfs = append(spfs, t)
		}
	}
	nullMX := len(mx) == 1 && strings.HasPrefix(strings.TrimSpace(mx[0]), "0 .")
	receivesMail := len(mx) > 0 && !nullMX

	spf := map[string]any{"record": nil}
	switch len(spfs) {
	case 0:
		issues = append(issues, "no SPF record: receivers can't tell which servers may send as this domain")
	case 1:
	default:
		issues = append(issues, "more than one SPF record: SPF fails (permerror) until they are merged into one")
	}
	if len(spfs) > 0 {
		rec := spfs[0]
		spf["record"] = rec
		all := ""
		lookups := 0
		for _, term := range strings.Fields(strings.ToLower(rec))[1:] {
			mech := strings.TrimLeft(term, "+-~?")
			name, _, _ := strings.Cut(mech, ":")
			name, _, _ = strings.Cut(name, "/")
			if strings.HasPrefix(mech, "redirect=") {
				lookups++
				continue
			}
			switch name {
			case "include", "a", "mx", "ptr", "exists":
				lookups++
			case "all":
				all = term
				if all == "all" {
					all = "+all"
				}
			}
		}
		spf["all"] = nilIfEmpty(all)
		spf["dns_lookups_top_level"] = lookups
		switch all {
		case "-all":
		case "~all":
			if !receivesMail {
				issues = append(issues, "SPF ends ~all (soft fail); a domain that sends no mail should use -all")
			}
		case "+all", "?all":
			issues = append(issues, "SPF ends "+all+": it authorises (or doesn't judge) every server, so it stops no spoofing")
		case "":
			if !strings.Contains(strings.ToLower(rec), "redirect=") {
				issues = append(issues, "SPF has no all mechanism: unlisted servers get a neutral result")
			}
		}
		if lookups > 10 {
			issues = append(issues, fmt.Sprintf("SPF needs %d DNS lookups at the top level alone (limit 10)", lookups))
		}
	}

	dmarc := map[string]any{"record": nil, "policy": nil}
	var dmarcRec string
	for _, t := range dmarcTXT {
		if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
			dmarcRec = t
			break
		}
	}
	if dmarcRec == "" {
		issues = append(issues, "no DMARC record at _dmarc: receivers have no policy for mail that fails SPF/DKIM")
	} else {
		dmarc["record"] = dmarcRec
		tags := map[string]string{}
		for _, kv := range strings.Split(dmarcRec, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
			if ok {
				tags[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
		}
		p := strings.ToLower(tags["p"])
		dmarc["policy"] = nilIfEmpty(p)
		dmarc["report_to"] = nilIfEmpty(tags["rua"])
		switch p {
		case "reject":
		case "quarantine":
		case "none":
			issues = append(issues, "DMARC p=none: monitoring only, spoofed mail is still delivered")
		default:
			issues = append(issues, "DMARC record has no valid p= policy")
		}
	}
	if !receivesMail && dmarcRec != "" && dmarc["policy"] != "reject" {
		issues = append(issues, "domain receives no mail: DMARC p=reject is the safe setting")
	}

	return map[string]any{
		"receives_mail": receivesMail,
		"null_mx":       nullMX,
		"spf":           spf,
		"dmarc":         dmarc,
		"issues":        issues,
	}
}
