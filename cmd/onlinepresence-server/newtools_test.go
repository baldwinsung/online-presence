package main

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"testing"
)

// fakeDNS answers from a fixed table keyed "TYPE name"; anything else is
// NXDOMAIN.
func fakeDNS(table map[string][]string) func(context.Context, string, string) (dnsAnswer, error) {
	return func(_ context.Context, name, qtype string) (dnsAnswer, error) {
		data, ok := table[qtype+" "+name]
		if !ok {
			return dnsAnswer{Status: 3}, nil
		}
		a := dnsAnswer{}
		for _, d := range data {
			a.Answers = append(a.Answers, dnsRR{Name: name, Type: dnsTypes[qtype], Data: d})
		}
		return a, nil
	}
}

func viasatLookups() lookups {
	l := fakeLookups()
	l.dns = fakeDNS(map[string][]string{
		"TXT 55.128.196.99.origin.asn.cymru.com": {"7155 | 99.196.0.0/15 | US | arin | 2008-04-21"},
		"TXT AS7155.asn.cymru.com":               {"7155 | US | arin | 2004-08-31 | VIASAT-SP-BACKBONE - ViaSat,Inc., US"},
		"TXT 4.4.8.8.origin.asn.cymru.com":       {"15169 | 8.8.4.0/24 | US | arin | 1992-12-01", "15169 | 8.0.0.0/9 | US | arin | 1992-12-01"},
		"TXT AS15169.asn.cymru.com":              {"15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"},
		"PTR 4.4.8.8.in-addr.arpa":               {"dns.google."},
		"TXT 9.2.0.203.origin.asn.cymru.com":     {"64500 | 203.0.2.0/24 | US | arin | 2020-01-01"},
		"TXT AS64500.asn.cymru.com":              {"64500 | US | arin | 2020-01-01 | EXAMPLE-NET - Example ISP, US"},
		"PTR 9.2.0.203.in-addr.arpa":             {"pool-203-0-2-9.nycmny.fios.example.net."},
	})
	l.torExits = func(context.Context) (map[string]bool, error) { return map[string]bool{"185.220.101.1": true}, nil }
	l.hostLookup = func(_ context.Context, name string) ([]string, error) {
		switch name {
		case "2.0.0.127.zen.spamhaus.org":
			return []string{"127.0.0.2", "127.0.0.10"}, nil
		case "2.0.0.127.bl.spamcop.net":
			return []string{"127.255.255.254"}, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return l
}

func TestIPType(t *testing.T) {
	l := viasatLookups()
	for ip, want := range map[string][]string{
		"99.196.128.55": {`"category":"satellite"`, `"asn":7155`, `"shared_pool_likely":true`, `"announced_prefix":"99.196.0.0/15"`},
		"8.8.4.4":       {`"category":"cloud_or_hosting"`, `"announced_prefix":"8.8.4.0/24"`, `"ptr":["dns.google"]`},
		"203.0.2.9":     {`"category":"residential"`, `contains \"fios\"`},
		"185.220.101.1": {`"category":"tor_exit"`, `"tor_exit":true`},
		"10.1.2.3":      {`"category":"private_or_reserved"`},
	} {
		v, err := ipType(context.Background(), l, ip)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(v)
		for _, w := range want {
			if !strings.Contains(string(b), w) {
				t.Errorf("%s: missing %s in %s", ip, w, b)
			}
		}
	}
}

func TestIPInfoRouting(t *testing.T) {
	v, err := ipInfo(context.Background(), viasatLookups(), "99.196.128.55")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	for _, w := range []string{`"asn":7155`, `"as_name":"VIASAT-SP-BACKBONE - ViaSat,Inc., US"`, `"ptr":null`, `"holder":"Google LLC"`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("missing %s in %s", w, b)
		}
	}
}

func TestIPBlocklists(t *testing.T) {
	v, err := ipBlocklists(context.Background(), viasatLookups(), "127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	s := string(b)
	for _, w := range []string{`"listed_on":["Spamhaus ZEN"]`, `"not_checked":["SpamCop"]`, `PBL (ISP-declared dynamic range`} {
		if !strings.Contains(s, w) {
			t.Errorf("missing %s in %s", w, s)
		}
	}
	if _, err := ipBlocklists(context.Background(), viasatLookups(), "2001:db8::1"); err == nil {
		t.Error("IPv6 accepted")
	}
}

func TestDNSRecords(t *testing.T) {
	l := fakeLookups()
	l.dns = fakeDNS(map[string][]string{
		"A example.com":                {"93.184.215.14"},
		"NS example.com":               {"b.iana-servers.net.", "a.iana-servers.net."},
		"MX example.com":               {"0 ."},
		"TXT example.com":              {"v=spf1 -all", "_k2n1y4vw3qtb4skdx9e7dxt97qrmmq9"},
		"TXT _dmarc.example.com":       {"v=DMARC1;p=reject;sp=reject;adkim=s;aspf=s"},
		"A spoofable.example":          {"192.0.2.1"},
		"MX spoofable.example":         {"10 mx.spoofable.example."},
		"TXT spoofable.example":        {"v=spf1 include:a.example ~all", "v=spf1 a -all"},
		"TXT _dmarc.spoofable.example": {"v=DMARC1; p=none; rua=mailto:d@spoofable.example"},
	})
	v, err := dnsRecords(context.Background(), l, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(v)
	s := string(b)
	for _, w := range []string{`"null_mx":true`, `"receives_mail":false`, `"policy":"reject"`, `"issues":null`, `"NS":["a.iana-servers.net.","b.iana-servers.net."]`} {
		if !strings.Contains(s, w) {
			t.Errorf("example.com: missing %s in %s", w, s)
		}
	}
	v, _ = dnsRecords(context.Background(), l, "spoofable.example")
	b, _ = json.Marshal(v)
	s = string(b)
	for _, w := range []string{"more than one SPF record", "DMARC p=none", `"host":"mx.spoofable.example"`} {
		if !strings.Contains(s, w) {
			t.Errorf("spoofable: missing %s in %s", w, s)
		}
	}
	v, _ = dnsRecords(context.Background(), l, "nx.example")
	if b, _ := json.Marshal(v); !strings.Contains(string(b), `"exists":false`) {
		t.Errorf("nx: %s", b)
	}
}

func TestDomainStatus(t *testing.T) {
	out := map[string]any{}
	addDomainStatus(out, []string{"client transfer prohibited", "pending transfer", "clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited"}, []string{"ADA.NS.CLOUDFLARE.COM."})
	b, _ := json.Marshal(out)
	for _, w := range []string{`"transfer_locked":true`, `"pending_transfer":true`, `"clientDeleteProhibited"`, `"nameservers":["ada.ns.cloudflare.com"]`} {
		if !strings.Contains(string(b), w) {
			t.Errorf("missing %s in %s", w, b)
		}
	}
}

func TestUnquoteTXT(t *testing.T) {
	for in, want := range map[string]string{
		`v=spf1 -all`:                "v=spf1 -all",
		`"v=spf1 " "include:x -all"`: "v=spf1 include:x -all",
		`"a\"b"`:                     `a"b`,
	} {
		if got := unquoteTXT(in); got != want {
			t.Errorf("unquoteTXT(%s) = %q, want %q", in, got, want)
		}
	}
}
