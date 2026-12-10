package main

// lookup: every lookup for one domain or IP, run in parallel, one section
// per lookup. A failed section carries {"error": ...}; the rest still answer.

import (
	"context"
	"net"
	"sync"
)

type domainLookup func(ctx context.Context, d string) (map[string]any, error)

// sections runs each named function in parallel and collects the results.
type sections struct {
	mu  sync.Mutex
	wg  sync.WaitGroup
	out map[string]any
}

func (s *sections) run(name string, f func() (any, error)) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		v, err := f()
		if err != nil {
			v = map[string]any{"error": err.Error()}
		}
		s.mu.Lock()
		s.out[name] = v
		s.mu.Unlock()
	}()
}

func lookupIP(ctx context.Context, l lookups, ip net.IP) map[string]any {
	s := &sections{out: map[string]any{"target": ip.String(), "kind": "ip"}}
	addr := ip.String()
	s.run("ip_info", func() (any, error) { return ipInfo(ctx, l, addr) })
	s.run("ip_type", func() (any, error) { return ipType(ctx, l, addr) })
	if ip.To4() != nil {
		s.run("blocklists", func() (any, error) { return ipBlocklists(ctx, l, addr) })
	} else {
		s.run("blocklists", func() (any, error) {
			return map[string]any{"note": "blocklists are checked for IPv4 addresses only"}, nil
		})
	}
	s.wg.Wait()
	return s.out
}

func lookupDomain(ctx context.Context, l lookups, d string, registration, hosting, cert domainLookup) map[string]any {
	s := &sections{out: map[string]any{"target": d, "kind": "domain"}}
	strip := func(m map[string]any, err error) (any, error) {
		if err != nil {
			return nil, err
		}
		delete(m, "domain")
		return m, nil
	}
	s.run("registration", func() (any, error) { return strip(registration(ctx, d)) })
	s.run("dns", func() (any, error) { return strip(dnsRecords(ctx, l, d)) })
	s.run("certificate", func() (any, error) { return strip(cert(ctx, d)) })
	// Hosting first, then what kind of network its IP is on.
	s.run("hosting", func() (any, error) {
		h, err := hosting(ctx, d)
		if err != nil {
			return nil, err
		}
		delete(h, "domain")
		ip, _ := h["ip"].(string)
		if ip == "" {
			return h, nil
		}
		if t, err := ipType(ctx, l, ip); err == nil {
			h["ip_type"] = t
		} else {
			h["ip_type"] = map[string]any{"error": err.Error()}
		}
		if b, err := ipBlocklists(ctx, l, ip); err == nil {
			h["blocklists"] = b
		} else {
			h["blocklists"] = map[string]any{"error": err.Error()}
		}
		return h, nil
	})
	s.wg.Wait()
	return s.out
}
