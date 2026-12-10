package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func lookupTestServer() *mcpServer {
	l := viasatLookups()
	f := fakeLookups()
	l.whois, l.resolveA, l.rdapName, l.cert = f.whois, f.resolveA, f.rdapName, f.cert
	return newMCPServer(l, mcpOptions{})
}

func callLookup(t *testing.T, s *mcpServer, target string) (string, bool) {
	t.Helper()
	res := s.call(context.Background(), s.byName["lookup"], map[string]any{"target": target})
	text := res["content"].([]map[string]any)[0]["text"].(string)
	var v any
	if err := json.Unmarshal([]byte(text), &v); err != nil {
		t.Fatalf("%s: bad JSON: %v", target, err)
	}
	b, _ := json.Marshal(v)
	return string(b), res["isError"].(bool)
}

func TestLookupIP(t *testing.T) {
	s := lookupTestServer()
	got, isErr := callLookup(t, s, " 99.196.128.55 ")
	if isErr {
		t.Fatal(got)
	}
	for _, w := range []string{`"kind":"ip"`, `"ip_info":{`, `"asn":7155`, `"category":"satellite"`, `"blocklists":{`} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s in %s", w, got)
		}
	}
	got, _ = callLookup(t, s, "[2001:db8::1]")
	if !strings.Contains(got, "IPv4 addresses only") {
		t.Errorf("IPv6 blocklist note missing: %s", got)
	}
}

func TestLookupDomain(t *testing.T) {
	s := lookupTestServer()
	got, isErr := callLookup(t, s, "https://google.com/search?q=x")
	if isErr {
		t.Fatal(got)
	}
	for _, w := range []string{`"kind":"domain"`, `"target":"google.com"`, `"registrar":"MarkMonitor, Inc."`, `"provider":"Google LLC"`, `"ip_type":{`, `"certificate":{`, `"dns":{`} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %s in %s", w, got)
		}
	}
	if _, isErr := callLookup(t, s, "not a target!"); !isErr {
		t.Error("garbage target accepted")
	}
}
