// Command onlinepresence is a thin command-line client for onlinepresence-server.
// It makes one MCP call (online_presence, or ip_info for IP addresses) and
// prints the report. By default it starts onlinepresence-server locally over
// stdio; all DNS, WHOIS and TLS work happens in the server.
//
//	onlinepresence example.com
//	onlinepresence 8.8.8.8 1.1.1.1      # IP holder + abuse contacts (ip_info)
//	onlinepresence -json example.com
//	onlinepresence -server http://127.0.0.1:8090/ example.com
//
// ONLINEPRESENCE_URL or -server uses a remote server over Streamable HTTP
// instead. ONLINEPRESENCE_TOKEN, if set, is sent to it as a Bearer token.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	server := flag.String("server", os.Getenv("ONLINEPRESENCE_URL"), "MCP endpoint of a remote server (default: run onlinepresence-server locally)")
	asJSON := flag.Bool("json", false, "print the raw JSON report")
	timeout := flag.Duration("timeout", 60*time.Second, "overall timeout")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: onlinepresence [flags] <domain>\n       onlinepresence [flags] <ip> [ip...]\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() == 0 {
		flag.Usage()
		os.Exit(2)
	}
	tool, args := "online_presence", map[string]any{"domain": flag.Arg(0)}
	if net.ParseIP(flag.Arg(0)) != nil {
		tool, args = "ip_info", map[string]any{"ip": strings.Join(flag.Args(), ",")}
	} else if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var raw []byte
	var err error
	if *server == "" {
		raw, err = callLocal(ctx, serverBinary(), tool, args)
	} else {
		raw, err = call(ctx, http.DefaultClient, *server, os.Getenv("ONLINEPRESENCE_TOKEN"), tool, args)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "onlinepresence:", err)
		os.Exit(1)
	}
	if *asJSON {
		os.Stdout.Write(append(raw, '\n'))
		return
	}
	if tool == "ip_info" {
		if err := renderIPs(os.Stdout, raw); err != nil {
			fmt.Fprintln(os.Stderr, "onlinepresence: unexpected report:", err)
			os.Exit(1)
		}
		return
	}
	var r report
	if err := json.Unmarshal(raw, &r); err != nil {
		fmt.Fprintln(os.Stderr, "onlinepresence: unexpected report:", err)
		os.Exit(1)
	}
	render(os.Stdout, r)
}

// serverBinary is the onlinepresence-server beside this program, else the one
// on PATH.
func serverBinary() string {
	const name = "onlinepresence-server"
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return name
}

// request is the JSON-RPC tools/call both transports send.
func request(tool string, args map[string]any) []byte {
	body, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args},
	})
	return body
}

// callLocal starts the server in stdio mode for one call.
func callLocal(ctx context.Context, bin, tool string, args map[string]any) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, "mcp")
	cmd.Stdin = bytes.NewReader(append(request(tool, args), '\n'))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", bin, err)
	}
	return result(out, bin)
}

// call runs tools/call for tool and returns the tool's JSON text.
func call(ctx context.Context, c *http.Client, server, token, tool string, args map[string]any) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(request(tool, args)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-06-18")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return result(b, fmt.Sprintf("%s: HTTP %d", server, resp.StatusCode))
}

// result extracts the tool's JSON text from a JSON-RPC response; from names
// the source in errors.
func result(b []byte, from string) ([]byte, error) {
	var rpc struct {
		Result *struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(b, &rpc); err != nil {
		return nil, fmt.Errorf("%s: %s", from, strings.TrimSpace(string(b)))
	}
	if rpc.Error != nil {
		return nil, errors.New(rpc.Error.Message)
	}
	if rpc.Result == nil || len(rpc.Result.Content) == 0 {
		return nil, fmt.Errorf("%s: empty result", from)
	}
	text := []byte(rpc.Result.Content[0].Text)
	if rpc.Result.IsError {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(text, &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, errors.New(string(text))
	}
	return text, nil
}

type report struct {
	Domain       string `json:"domain"`
	Registration struct {
		Error           string   `json:"error"`
		Registrar       string   `json:"registrar"`
		Created         string   `json:"created"`
		Expires         string   `json:"expires"`
		Status          []string `json:"status"`
		TransferLocked  bool     `json:"transfer_locked"`
		PendingTransfer bool     `json:"pending_transfer"`
		Nameservers     []string `json:"nameservers"`
	} `json:"registration"`
	Hosting struct {
		Error    string   `json:"error"`
		IP       string   `json:"ip"`
		AllIPv4  []string `json:"all_ipv4"`
		Provider string   `json:"provider"`
	} `json:"hosting"`
	Certificate struct {
		Error         string   `json:"error"`
		Subject       string   `json:"subject"`
		Issuer        string   `json:"issuer"`
		NotBefore     string   `json:"not_before"`
		NotAfter      string   `json:"not_after"`
		DaysRemaining int      `json:"days_remaining"`
		Expired       bool     `json:"expired"`
		SAN           []string `json:"san"`
	} `json:"certificate"`
}

func render(w io.Writer, r report) {
	row := func(k, v string) {
		if v == "" {
			v = "-"
		}
		fmt.Fprintf(w, "%-18s %s\n", k+":", v)
	}
	head := func(t string) { fmt.Fprintf(w, "\n%s\n%s\n", t, strings.Repeat("-", len(t))) }

	head("Domain registration")
	row("Domain", r.Domain)
	if e := r.Registration.Error; e != "" {
		row("Error", e)
	} else {
		row("Registrar", r.Registration.Registrar)
		row("Created", r.Registration.Created)
		row("Expires", r.Registration.Expires)
		if st := r.Registration.Status; len(st) > 0 {
			flags := ""
			if r.Registration.PendingTransfer {
				flags = " (TRANSFER PENDING)"
			} else if !r.Registration.TransferLocked {
				flags = " (no transfer lock)"
			}
			row("Status", strings.Join(st, ", ")+flags)
		}
		row("Name servers", strings.Join(r.Registration.Nameservers, ", "))
	}

	head("Hosting")
	if e := r.Hosting.Error; e != "" {
		row("Error", e)
	} else {
		row("A record", strings.Join(r.Hosting.AllIPv4, ", "))
		row("Provider", r.Hosting.Provider)
	}

	head("TLS certificate")
	if e := r.Certificate.Error; e != "" {
		row("Error", e)
	} else {
		c := r.Certificate
		row("Subject", c.Subject)
		row("Issuer", c.Issuer)
		row("Not before", c.NotBefore)
		state := fmt.Sprintf("%d days left", c.DaysRemaining)
		if c.Expired {
			state = "EXPIRED"
		}
		row("Not after", c.NotAfter+" ("+state+")")
		row("SANs", fmt.Sprint(len(c.SAN)))
		for _, s := range c.SAN {
			fmt.Fprintf(w, "%-18s %s\n", "", s)
		}
	}
}

type contact struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	Phone string `json:"phone"`
}

type ipReport struct {
	IP          string    `json:"ip"`
	Error       string    `json:"error"`
	Holder      string    `json:"holder"`
	NetworkName string    `json:"network_name"`
	CIDR        []string  `json:"cidr"`
	Range       string    `json:"range"`
	Country     string    `json:"country"`
	ASN         int       `json:"asn"`
	ASName      string    `json:"as_name"`
	Prefix      string    `json:"announced_prefix"`
	PTR         []string  `json:"ptr"`
	Abuse       []contact `json:"abuse"`
	NOC         []contact `json:"noc"`
	Technical   []contact `json:"technical"`
}

// renderIPs prints ip_info's result: one object, or {"results": [...]}.
func renderIPs(w io.Writer, raw []byte) error {
	var many struct {
		Results []ipReport `json:"results"`
	}
	if err := json.Unmarshal(raw, &many); err != nil {
		return err
	}
	if many.Results == nil {
		var one ipReport
		if err := json.Unmarshal(raw, &one); err != nil {
			return err
		}
		many.Results = []ipReport{one}
	}
	row := func(k, v string) {
		if v == "" {
			v = "-"
		}
		fmt.Fprintf(w, "%-18s %s\n", k+":", v)
	}
	for _, r := range many.Results {
		fmt.Fprintf(w, "\n%s\n%s\n", r.IP, strings.Repeat("-", len(r.IP)))
		if r.Error != "" {
			row("Error", r.Error)
			continue
		}
		row("Holder", r.Holder)
		row("Network", r.NetworkName)
		row("CIDR", strings.Join(r.CIDR, ", "))
		row("Country", strings.ToUpper(r.Country))
		if r.ASN != 0 {
			row("Routed by", fmt.Sprintf("AS%d %s (%s)", r.ASN, r.ASName, r.Prefix))
		}
		row("Reverse DNS", strings.Join(r.PTR, ", "))
		for _, g := range []struct {
			label string
			cs    []contact
		}{{"Abuse", r.Abuse}, {"NOC", r.NOC}, {"Technical", r.Technical}} {
			for _, c := range g.cs {
				parts := []string{}
				for _, p := range []string{c.Name, c.Email, c.Phone} {
					if p != "" {
						parts = append(parts, p)
					}
				}
				row(g.label, strings.Join(parts, "  "))
			}
		}
	}
	return nil
}
