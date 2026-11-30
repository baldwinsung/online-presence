package main

// ip_blocklists: is an IPv4 address on the common mail/abuse DNS
// blocklists (DNSBLs)? Queries go to the system resolver, not DoH: the big
// lists (Spamhaus especially) refuse queries that arrive via public
// resolvers such as Google or Cloudflare DNS, and say so with a
// 127.255.255.x answer, which is reported as "refused", never as "listed".

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
)

type dnsbl struct {
	zone, name, about string
}

var dnsbls = []dnsbl{
	{"zen.spamhaus.org", "Spamhaus ZEN", "spam sources, exploited hosts, policy (dynamic ranges)"},
	{"bl.spamcop.net", "SpamCop", "reported spam sources"},
	{"psbl.surriel.com", "PSBL", "spam-trap hits"},
	{"bl.mailspike.net", "Mailspike", "poor sending reputation"},
	{"dnsbl-1.uceprotect.net", "UCEPROTECT L1", "single IPs seen spamming"},
	{"dnsbl.dronebl.org", "DroneBL", "botnets, open proxies, scanners"},
}

// spamhausCodes explains Spamhaus ZEN return codes.
var spamhausCodes = map[string]string{
	"127.0.0.2": "SBL (spam source)", "127.0.0.3": "SBL CSS (snowshoe spam)",
	"127.0.0.4": "XBL (exploited / infected host)", "127.0.0.9": "SBL DROP",
	"127.0.0.10": "PBL (ISP-declared dynamic range, shouldn't send mail direct)",
	"127.0.0.11": "PBL (Spamhaus-declared dynamic range)",
}

func netipFrom(ip net.IP) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(ip)
	return a.Unmap(), ok
}

func ipBlocklists(ctx context.Context, l lookups, list string) (any, error) {
	ips, err := parseIPs(list)
	if err != nil {
		return nil, err
	}
	for _, ip := range ips {
		if ip.To4() == nil {
			return nil, errors.New("blocklists are checked for IPv4 addresses only: " + ip.String())
		}
	}
	results := make([]map[string]any, len(ips))
	for i, ip := range ips {
		results[i] = map[string]any{"ip": ip.String()}
	}
	checks := make([][]map[string]any, len(ips))
	for i := range checks {
		checks[i] = make([]map[string]any, len(dnsbls))
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, ip := range ips {
		labels, _ := reverseLabels(ip)
		for j, bl := range dnsbls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				checks[i][j] = checkDNSBL(ctx, l, labels, bl)
			}()
		}
	}
	wg.Wait()
	for i := range ips {
		listed, refused := []string{}, []string{}
		for _, c := range checks[i] {
			switch c["result"] {
			case "listed":
				listed = append(listed, c["list"].(string))
			case "refused", "error":
				refused = append(refused, c["list"].(string))
			}
		}
		results[i]["listed_on"] = listed
		results[i]["not_checked"] = refused
		results[i]["checks"] = checks[i]
		if a, ok := netipFrom(ips[i]); ok && !isPublicAddr(a) {
			results[i]["note"] = "not a public address: blocklists don't list it"
		}
	}
	if len(results) == 1 {
		return results[0], nil
	}
	return map[string]any{"results": results}, nil
}

func checkDNSBL(ctx context.Context, l lookups, labels string, bl dnsbl) map[string]any {
	out := map[string]any{"list": bl.name, "zone": bl.zone, "covers": bl.about}
	addrs, err := l.hostLookup(ctx, labels+"."+bl.zone)
	if err != nil {
		var de *net.DNSError
		if errors.As(err, &de) && de.IsNotFound {
			out["result"] = "not_listed"
			return out
		}
		out["result"] = "error"
		out["detail"] = err.Error()
		return out
	}
	if len(addrs) == 0 {
		out["result"] = "not_listed"
		return out
	}
	var codes, meaning []string
	refused := false
	for _, a := range addrs {
		codes = append(codes, a)
		if strings.HasPrefix(a, "127.255.255.") {
			refused = true
		}
		if bl.zone == "zen.spamhaus.org" {
			if m, ok := spamhausCodes[a]; ok {
				meaning = append(meaning, m)
			}
		}
	}
	out["codes"] = codes
	switch {
	case refused:
		out["result"] = "refused"
		out["detail"] = "the list refused the query (usually: it came through a public or high-volume resolver); result unknown"
	case !strings.HasPrefix(addrs[0], "127."):
		out["result"] = "error"
		out["detail"] = "unexpected answer (resolver may be rewriting NXDOMAIN)"
	default:
		out["result"] = "listed"
		if len(meaning) > 0 {
			out["meaning"] = meaning
		}
	}
	return out
}
