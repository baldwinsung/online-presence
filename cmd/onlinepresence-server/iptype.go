package main

// Routing data (origin ASN, announced prefix, AS name) from Team Cymru's
// IP-to-ASN DNS service, reverse DNS, and ip_type: a best-effort guess at
// what kind of network an address is on (cloud/hosting, CDN, satellite,
// mobile, ISP/residential, Tor exit), mainly to answer "is this a shared
// pool that must never go on an allowlist?".

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// routing is an address's BGP origin as Team Cymru sees it.
type routing struct {
	ASN      int
	OtherASN []int // multi-origin prefixes
	Prefix   string
	Country  string
	Registry string
	ASName   string
}

func cymruFields(txt string) []string {
	f := strings.Split(txt, "|")
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	return f
}

// lookupRouting asks Team Cymru: <reversed ip>.origin(6).asn.cymru.com TXT
// gives "ASN [ASN...] | prefix | CC | registry | date", and
// AS<n>.asn.cymru.com TXT gives "ASN | CC | registry | date | AS name".
func lookupRouting(ctx context.Context, l lookups, ip net.IP) (*routing, error) {
	if l.dns == nil {
		return nil, fmt.Errorf("no DNS lookup configured")
	}
	labels, v6 := reverseLabels(ip)
	zone := ".origin.asn.cymru.com"
	if v6 {
		zone = ".origin6.asn.cymru.com"
	}
	a, err := l.dns(ctx, labels+zone, "TXT")
	if err != nil {
		return nil, err
	}
	txt := a.of("TXT")
	if len(txt) == 0 {
		return nil, nil // not announced
	}
	// Several TXT answers mean several covering prefixes: keep the most specific.
	best, bestLen := "", -1
	for _, t := range txt {
		f := cymruFields(t)
		if len(f) < 2 {
			continue
		}
		if _, n, err := net.ParseCIDR(f[1]); err == nil {
			if ones, _ := n.Mask.Size(); ones > bestLen {
				best, bestLen = t, ones
			}
		}
	}
	if best == "" {
		best = txt[0]
	}
	f := cymruFields(best)
	r := &routing{}
	for i, s := range strings.Fields(f[0]) {
		n, err := strconv.Atoi(s)
		if err != nil {
			continue
		}
		if i == 0 {
			r.ASN = n
		} else {
			r.OtherASN = append(r.OtherASN, n)
		}
	}
	if len(f) > 1 {
		r.Prefix = f[1]
	}
	if len(f) > 2 {
		r.Country = f[2]
	}
	if len(f) > 3 {
		r.Registry = f[3]
	}
	if r.ASN == 0 {
		return r, nil
	}
	if a, err := l.dns(ctx, fmt.Sprintf("AS%d.asn.cymru.com", r.ASN), "TXT"); err == nil {
		if t := a.of("TXT"); len(t) > 0 {
			if f := cymruFields(t[0]); len(f) >= 5 {
				r.ASName = f[4]
			}
		}
	}
	return r, nil
}

func lookupPTR(ctx context.Context, l lookups, ip net.IP) ([]string, error) {
	if l.dns == nil {
		return nil, fmt.Errorf("no DNS lookup configured")
	}
	a, err := l.dns(ctx, ptrQueryName(ip), "PTR")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range a.of("PTR") {
		out = append(out, strings.TrimSuffix(p, "."))
	}
	return out, nil
}

// addRouting adds asn / as_name / announced_prefix / ptr to an ip_info
// result. Failures leave the fields null: the registry record is the
// main answer.
func addRouting(ctx context.Context, l lookups, ip net.IP, out map[string]any) {
	out["asn"], out["as_name"], out["announced_prefix"], out["ptr"] = nil, nil, nil, nil
	if l.dns == nil {
		return
	}
	var wg sync.WaitGroup
	var r *routing
	var ptr []string
	wg.Add(2)
	go func() { defer wg.Done(); r, _ = lookupRouting(ctx, l, ip) }()
	go func() { defer wg.Done(); ptr, _ = lookupPTR(ctx, l, ip) }()
	wg.Wait()
	if r != nil && r.ASN != 0 {
		out["asn"] = r.ASN
		out["as_name"] = nilIfEmpty(r.ASName)
		out["announced_prefix"] = nilIfEmpty(r.Prefix)
	}
	if len(ptr) > 0 {
		out["ptr"] = ptr
	}
}

// --- Tor exit list ---

const torExitListURL = "https://check.torproject.org/torbulkexitlist"

var torCache struct {
	sync.Mutex
	set     map[string]bool
	fetched time.Time
}

// torExitSet returns the Tor Project's current exit addresses, refreshed
// at most hourly. A failed refresh keeps serving the last good list.
func torExitSet(ctx context.Context) (map[string]bool, error) {
	torCache.Lock()
	defer torCache.Unlock()
	if torCache.set != nil && time.Since(torCache.fetched) < time.Hour {
		return torCache.set, nil
	}
	set, err := fetchTorExits(ctx)
	if err != nil {
		if torCache.set != nil {
			return torCache.set, nil
		}
		return nil, err
	}
	torCache.set, torCache.fetched = set, time.Now()
	return set, nil
}

func fetchTorExits(ctx context.Context) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, torExitListURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tor exit list: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, line := range strings.Split(string(b), "\n") {
		if ip := net.ParseIP(strings.TrimSpace(line)); ip != nil {
			set[ip.String()] = true
		}
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("tor exit list: empty")
	}
	return set, nil
}

// --- classification ---

const (
	catTor       = "tor_exit"
	catHosting   = "cloud_or_hosting"
	catCDN       = "cdn_or_proxy"
	catSatellite = "satellite"
	catMobile    = "mobile_carrier"
	catISP       = "isp"
	catResident  = "residential"
	catUnknown   = "unknown"
)

type knownAS struct{ cat, name string }

// knownASNs are networks whose type is unambiguous. Everything else is
// classified from the AS name and reverse DNS.
var knownASNs = map[int]knownAS{
	16509: {catHosting, "Amazon AWS"}, 14618: {catHosting, "Amazon AWS"},
	15169: {catHosting, "Google"}, 396982: {catHosting, "Google Cloud"},
	8075: {catHosting, "Microsoft (Azure)"}, 14061: {catHosting, "DigitalOcean"},
	63949: {catHosting, "Akamai Connected Cloud (Linode)"}, 16276: {catHosting, "OVHcloud"},
	24940: {catHosting, "Hetzner"}, 20473: {catHosting, "Vultr (Choopa)"},
	31898: {catHosting, "Oracle Cloud"}, 36352: {catHosting, "ColoCrossing"},
	51167: {catHosting, "Contabo"}, 60781: {catHosting, "Leaseweb"}, 9009: {catHosting, "M247"},
	13335: {catCDN, "Cloudflare (incl. WARP / iCloud Private Relay egress)"},
	20940: {catCDN, "Akamai"}, 16625: {catCDN, "Akamai"}, 54113: {catCDN, "Fastly"},
	7155:  {catSatellite, "Viasat (home satellite + in-flight Wi-Fi)"},
	40306: {catSatellite, "Viasat (home satellite + in-flight Wi-Fi)"},
	14593: {catSatellite, "SpaceX Starlink"}, 6621: {catSatellite, "Hughes Network Systems"},
	21928: {catMobile, "T-Mobile USA"}, 6167: {catMobile, "Verizon Wireless"}, 20057: {catMobile, "AT&T Mobility"},
	701: {catISP, "Verizon (Fios / business)"}, 7922: {catISP, "Comcast"}, 20115: {catISP, "Charter Spectrum"},
	7018: {catISP, "AT&T"}, 22773: {catISP, "Cox"}, 5650: {catISP, "Frontier"},
}

var nameHints = []struct {
	cat   string
	words []string
}{
	{catSatellite, []string{"satellite", "viasat", "starlink", "spacex", "hughes", "inmarsat", "intelsat", "gogo", "panasonic avionics", "oneweb", "eutelsat", "ses s.a"}},
	{catMobile, []string{"mobile", "wireless", "cellular", "cellco", "lte", "telefonica moviles"}},
	{catCDN, []string{"cloudflare", "akamai", "fastly", "cdn"}},
	{catHosting, []string{"hosting", "cloud", "datacenter", "data center", "server", "vps", "colo", "dedicated", "amazon", "digitalocean", "linode", "ovh", "hetzner", "vultr", "choopa", "contabo", "leaseweb", "m247"}},
}

var ptrHints = []struct {
	cat   string
	words []string
}{
	{catMobile, []string{"mobile", "lte", "5g", "wireless", "cell"}},
	{catSatellite, []string{"satellite", "sat.", "starlink", "viasat", "hughes"}},
	{catHosting, []string{"vps", "server", "host", "cloud", "compute", "ec2", "amazonaws", "googleusercontent", "linode", "vultr", "colo", "dedicated"}},
	{catResident, []string{"dsl", "cable", "fios", "dyn", "dynamic", "pool", "resid", "cust", "broadband", "ftth", "pppoe", "dhcp", "home"}},
}

func hint(s string, table []struct {
	cat   string
	words []string
}) (string, string) {
	s = strings.ToLower(s)
	for _, h := range table {
		for _, w := range h.words {
			if strings.Contains(s, w) {
				return h.cat, w
			}
		}
	}
	return "", ""
}

var adviceByCat = map[string]struct {
	shared bool
	advice string
}{
	catTor:       {true, "Tor exit: anyone on the Tor network appears from this address. Never allowlist; treat logins from it as anonymous."},
	catCDN:       {true, "CDN / proxy egress (e.g. Cloudflare WARP, iCloud Private Relay): shared by many users. Never allowlist."},
	catSatellite: {true, "Satellite carrier pool (CGNAT, shared by many customers, flights or ships). Never allowlist; the address changes between sessions."},
	catMobile:    {true, "Mobile carrier pool (CGNAT, shared by many subscribers). Never allowlist."},
	catHosting:   {false, "Cloud / hosting server: one tenant at a time, but could be anyone's server, a VPN or a scanner. Allowlist only an address you rent yourself."},
	catResident:  {false, "Residential line: usually one household, but dynamic: it can change on reconnect. Allowlist only with a way to update it."},
	catISP:       {false, "Fixed-line ISP (residential or business): usually one customer per address, possibly dynamic. Allowlist only if it's yours and you can update it."},
	catUnknown:   {false, "Not enough signal to classify. Check ip_info for the holder before trusting it."},
}

// ipType classifies every address in list. VPN providers aren't detected
// as such (they usually sit in hosting ASNs and show up as cloud_or_hosting).
func ipType(ctx context.Context, l lookups, list string) (any, error) {
	ips, err := parseIPs(list)
	if err != nil {
		return nil, err
	}
	var tor map[string]bool
	var torErr error
	if l.torExits != nil {
		tor, torErr = l.torExits(ctx)
	}
	results := make([]map[string]any, len(ips))
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, ip := range ips {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = classifyIP(ctx, l, ip, tor, torErr)
		}()
	}
	wg.Wait()
	if len(results) == 1 {
		return results[0], nil
	}
	return map[string]any{"results": results}, nil
}

func classifyIP(ctx context.Context, l lookups, ip net.IP, tor map[string]bool, torErr error) map[string]any {
	out := map[string]any{"ip": ip.String()}
	if a, ok := netipFrom(ip); ok && !isPublicAddr(a) {
		out["category"] = "private_or_reserved"
		out["shared_pool_likely"] = false
		out["allowlist_advice"] = "Not a public internet address (private, CGNAT 100.64/10, loopback or reserved)."
		return out
	}
	var signals []string
	var r *routing
	var ptr []string
	var rErr, pErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); r, rErr = lookupRouting(ctx, l, ip) }()
	go func() { defer wg.Done(); ptr, pErr = lookupPTR(ctx, l, ip) }()
	wg.Wait()

	cat, provider := "", ""
	isTor := tor[ip.String()]
	out["tor_exit"] = isTor
	if torErr != nil {
		out["tor_exit"] = nil
		signals = append(signals, "Tor exit list unavailable: "+torErr.Error())
	}
	if isTor {
		cat = catTor
		signals = append(signals, "listed on the Tor Project's exit list")
	}
	out["asn"], out["as_name"], out["announced_prefix"] = nil, nil, nil
	if rErr != nil {
		signals = append(signals, "ASN lookup failed: "+rErr.Error())
	} else if r == nil || r.ASN == 0 {
		signals = append(signals, "not announced in BGP (per Team Cymru)")
	} else {
		out["asn"], out["as_name"], out["announced_prefix"] = r.ASN, nilIfEmpty(r.ASName), nilIfEmpty(r.Prefix)
		provider = r.ASName
		if k, ok := knownASNs[r.ASN]; ok {
			provider = k.name
			if cat == "" {
				cat = k.cat
			}
			signals = append(signals, fmt.Sprintf("AS%d is a known %s network (%s)", r.ASN, k.cat, k.name))
		} else if c, w := hint(r.ASName, nameHints); c != "" {
			if cat == "" {
				cat = c
			}
			signals = append(signals, fmt.Sprintf("AS name %q contains %q", r.ASName, w))
		}
	}
	out["ptr"] = nil
	if pErr == nil && len(ptr) > 0 {
		out["ptr"] = ptr
		if c, w := hint(ptr[0], ptrHints); c != "" {
			signals = append(signals, fmt.Sprintf("reverse DNS %q contains %q", ptr[0], w))
			// Reverse DNS refines a generic ISP (residential vs mobile vs hosted) or fills a gap.
			if cat == "" || (cat == catISP && c != catHosting) {
				cat = c
			}
		}
	}
	if cat == "" {
		cat = catUnknown
	}
	out["category"] = cat
	out["provider"] = nilIfEmpty(provider)
	out["shared_pool_likely"] = adviceByCat[cat].shared
	out["allowlist_advice"] = adviceByCat[cat].advice
	out["signals"] = signals
	return out
}
