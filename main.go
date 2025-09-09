package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

const (
	defaultListenAddr      = ":9222"
	defaultDiscoveryServer = "whois.iana.org"
	defaultWhoisTimeout    = 5 * time.Second
	defaultRefreshInterval = 5 * time.Minute
)

type result struct {
	Domain      string
	WhoisServer string
	ExpiryDays  float64
	DurationSec float64
	Success     float64
	Err         string
}

type cache struct {
	mu   sync.RWMutex
	data map[string]result
}

func (c *cache) set(r result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.data == nil {
		c.data = map[string]result{}
	}
	c.data[strings.ToLower(r.Domain)] = r
}

func (c *cache) snapshot() []result {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]result, 0, len(c.data))
	for _, v := range c.data {
		out = append(out, v)
	}
	return out
}

// ---- WHOIS helpers ----

func whoisQuery(server, query string, timeout time.Duration) (string, error) {
	if server == "" {
		return "", errors.New("empty whois server")
	}
	addr := net.JoinHostPort(server, "43")
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return "", fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Padrão: enviar "<domain>\r\n"
	if _, err := conn.Write([]byte(query + "\r\n")); err != nil {
		return "", fmt.Errorf("write query: %w", err)
	}

	var b strings.Builder
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		b.WriteString(line)
		if err != nil {
			if err == io.EOF {
				break
			}
			return "", fmt.Errorf("read whois: %w", err)
		}
	}
	return b.String(), nil
}

// Dica/forçamento por TLD (antes de perguntar ao IANA)
var tldHints = map[string][]string{
	// .br: servidor oficial do registro
	"br": {"whois.registro.br", "whois.nic.br"},
	// outros exemplos que às vezes ajudam:
	// "uk": {"whois.nic.uk"},
	// "ru": {"whois.tcinet.ru"},
}

var rxWhoisLine = regexp.MustCompile(`(?im)^\s*(whois|refer)\s*:\s*([^\s]+)\s*$`)

func discoverWhoisServerFromIANA(tld string, timeout time.Duration) (string, error) {
	out, err := whoisQuery(defaultDiscoveryServer, tld, timeout)
	if err != nil {
		return "", err
	}
	m := rxWhoisLine.FindStringSubmatch(out)
	if len(m) >= 3 {
		return strings.TrimSpace(m[2]), nil
	}
	return "", fmt.Errorf("whois server not found on IANA for TLD %q", tld)
}

// chaves comuns de data de expiração em WHOIS
var expiryKeys = []*regexp.Regexp{
	regexp.MustCompile(`(?i)Registry Expiry Date:\s*(.+)`),
	regexp.MustCompile(`(?i)Registrar Registration Expiration Date:\s*(.+)`),
	regexp.MustCompile(`(?i)Expiration Date:\s*(.+)`),
	regexp.MustCompile(`(?i)Expiry Date:\s*(.+)`),
	regexp.MustCompile(`(?i)expires?\s*:\s*(.+)`),     // cobre "expires:" e "expire:"
	regexp.MustCompile(`(?i)paid-till\s*:\s*(.+)`),    // .ru
	regexp.MustCompile(`(?i)validity\s*:\s*(.+)`),     // alguns ccTLDs
	regexp.MustCompile(`(?i)renewal date\s*:\s*(.+)`), // variações
}

// formatos comuns de data
var timeLayouts = []string{
	time.RFC3339,           // 2006-01-02T15:04:05Z07:00
	"2006-01-02T15:04:05Z", // sem offset
	"2006-01-02 15:04:05Z",
	"2006-01-02 15:04:05",
	"2006-01-02",
	"02-Jan-2006",
	"02-Jan-2006 15:04:05 MST",
	"Mon Jan 2 15:04:05 MST 2006",
	"2006.01.02 15:04:05",
	"2006.01.02",
	"2006-01-02T15:04:05-0700", // sem dois-pontos no offset
	"20060102",                 // registro.br
	"20060102150405",           //registro.br
}

func parseExpiry(whoisText string) (time.Time, error) {
	for _, rx := range expiryKeys {
		m := rx.FindStringSubmatch(whoisText)
		if len(m) < 2 {
			continue
		}
		raw := strings.TrimSpace(m[1])
		raw = strings.TrimSpace(strings.SplitN(raw, "(", 2)[0])
		raw = strings.TrimSpace(strings.SplitN(raw, ";", 2)[0])
		raw = strings.TrimSpace(strings.SplitN(raw, "[", 2)[0])

		// fallback direto para YYYYMMDD
		if matched, _ := regexp.MatchString(`^\d{8}$`, raw); matched {
			if ts, err := time.Parse("20060102", raw); err == nil {
				return ts, nil
			}
		}

		for _, layout := range timeLayouts {
			if ts, err := time.Parse(layout, raw); err == nil {
				return ts, nil
			}
		}
	}
	return time.Time{}, errors.New("could not parse any expiry date")
}

func getTLD(domain string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(domain)), ".")
	if len(parts) < 2 {
		return domain
	}
	return parts[len(parts)-1]
}

func discoverServer(domain string, timeout time.Duration) (string, error) {
	tld := getTLD(domain)
	// 1) tenta hints fixos
	if servers, ok := tldHints[tld]; ok {
		for _, s := range servers {
			if s == "" {
				continue
			}
			// validamos conexão rapidamente
			conn, err := net.DialTimeout("tcp", net.JoinHostPort(s, "43"), time.Second)
			if err == nil {
				_ = conn.Close()
				return s, nil
			}
		}
	}
	// 2) cai para IANA
	srv, err := discoverWhoisServerFromIANA(tld, timeout)
	if err == nil && srv != "" {
		return srv, nil
	}
	return "", fmt.Errorf("no whois server for %s (tld=%s): %w", domain, tld, err)
}

func probeDomain(domain string, timeout time.Duration) result {
	start := time.Now()
	domain = strings.ToLower(strings.TrimSpace(domain))
	r := result{Domain: domain, Success: 0}

	if domain == "" || !strings.Contains(domain, ".") {
		r.DurationSec = time.Since(start).Seconds()
		r.Err = "invalid domain"
		return r
	}

	discSrv, err := discoverServer(domain, timeout)
	if err != nil {
		r.DurationSec = time.Since(start).Seconds()
		r.Err = "discover whois: " + err.Error()
		return r
	}
	r.WhoisServer = discSrv

	whoisText, err := whoisQuery(discSrv, domain, timeout)
	if err != nil {
		// Para .br, tenta fallback alternativo se falhar o primeiro
		if getTLD(domain) == "br" {
			for _, alt := range []string{"whois.registro.br", "whois.nic.br"} {
				if alt == discSrv {
					continue
				}
				if txt, e2 := whoisQuery(alt, domain, timeout); e2 == nil {
					whoisText = txt
					r.WhoisServer = alt
					err = nil
					break
				}
			}
		}
	}
	if err != nil {
		r.DurationSec = time.Since(start).Seconds()
		r.Err = "query whois: " + err.Error()
		return r
	}

	expiry, err := parseExpiry(whoisText)
	if err != nil {
		r.DurationSec = time.Since(start).Seconds()
		r.Err = "parse expiry: " + err.Error()
		return r
	}

	days := expiry.Sub(time.Now()).Hours() / 24.0
	r.ExpiryDays = math.Floor(days)
	r.Success = 1
	r.DurationSec = time.Since(start).Seconds()
	return r
}

// ---- Collector p/ /metrics ----

type exportCollector struct {
	cache *cache

	expiry    *prometheus.Desc
	duration  *prometheus.Desc
	success   *prometheus.Desc
	buildInfo *prometheus.Desc
	version   string
}

func newCollector(c *cache, version string) *exportCollector {
	labels := []string{"domain", "whois_server"}
	return &exportCollector{
		cache: c,
		expiry: prometheus.NewDesc("domain_expiry_days",
			"Dias restantes para expiração do domínio", labels, nil),
		duration: prometheus.NewDesc("domain_probe_duration_seconds",
			"Duração total da sonda WHOIS do domínio (segundos)", labels, nil),
		success: prometheus.NewDesc("domain_probe_success",
			"1 se a sonda WHOIS obteve data de expiração, caso contrário 0", labels, nil),
		buildInfo: prometheus.NewDesc("domain_whois_exporter_build_info",
			"Informações de build", nil, prometheus.Labels{"version": version}),
		version: version,
	}
}

func (c *exportCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.expiry
	ch <- c.duration
	ch <- c.success
	ch <- c.buildInfo
}

func (c *exportCollector) Collect(ch chan<- prometheus.Metric) {
	ch <- prometheus.MustNewConstMetric(c.buildInfo, prometheus.GaugeValue, 1)
	for _, r := range c.cache.snapshot() {
		ls := []string{r.Domain, r.WhoisServer}
		ch <- prometheus.MustNewConstMetric(c.expiry, prometheus.GaugeValue, r.ExpiryDays, ls...)
		ch <- prometheus.MustNewConstMetric(c.duration, prometheus.GaugeValue, r.DurationSec, ls...)
		ch <- prometheus.MustNewConstMetric(c.success, prometheus.GaugeValue, r.Success, ls...)
	}
}

// ---- HTTP Handlers ----

func probeHandler(timeout time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		target := req.URL.Query().Get("target")
		r := probeDomain(target, timeout)

		reg := prometheus.NewRegistry()
		labels := prometheus.Labels{
			"domain":       r.Domain,
			"whois_server": r.WhoisServer,
		}

		exp := prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "domain_expiry_days",
			Help:        "Dias restantes para expiração do domínio",
			ConstLabels: labels,
		})
		dur := prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "domain_probe_duration_seconds",
			Help:        "Duração total da sonda WHOIS do domínio (segundos)",
			ConstLabels: labels,
		})
		ok := prometheus.NewGauge(prometheus.GaugeOpts{
			Name:        "domain_probe_success",
			Help:        "1 se a sonda WHOIS obteve data de expiração, caso contrário 0",
			ConstLabels: labels,
		})

		exp.Set(r.ExpiryDays)
		dur.Set(r.DurationSec)
		ok.Set(r.Success)
		_ = reg.Register(exp)
		_ = reg.Register(dur)
		_ = reg.Register(ok)

		promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(w, req)
	}
}

func homeHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "domain-whois-exporter\n\n"+
			"Routes:\n"+
			"  /metrics  -> métricas de domínios configurados via DOMAINS\n"+
			"  /probe?target=example.com -> sonda estilo blackbox\n")
	}
}

func splitDomains(env string) []string {
	var out []string
	for _, d := range strings.Split(env, ",") {
		d = strings.TrimSpace(d)
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

func main() {
	listen := flag.String("web.listen-address", getEnv("LISTEN_ADDRESS", defaultListenAddr), "Endereço de escuta HTTP")
	timeoutSec := flag.Int("whois.timeout-seconds", getEnvInt("WHOIS_TIMEOUT_SECONDS", int(defaultWhoisTimeout/time.Second)), "Timeout WHOIS em segundos")
	refreshSec := flag.Int("refresh.interval-seconds", getEnvInt("REFRESH_INTERVAL_SECONDS", int(defaultRefreshInterval/time.Second)), "Intervalo de refresh para DOMAINS")
	domainsEnv := flag.String("domains", os.Getenv("DOMAINS"), "Lista de domínios separados por vírgula para coleta contínua (/metrics)")
	flag.Parse()

	timeout := time.Duration(*timeoutSec) * time.Second
	refresh := time.Duration(*refreshSec) * time.Second

	domains := splitDomains(*domainsEnv)
	c := &cache{}
	registry := prometheus.NewRegistry()
	registry.MustRegister(newCollector(c, "v0.1.1"))

	// Loop de atualização contínua (se DOMAINS fornecido)
	if len(domains) > 0 {
		go func() {
			ticker := time.NewTicker(refresh)
			defer ticker.Stop()
			for {
				for _, d := range domains {
					r := probeDomain(d, timeout)
					c.set(r)
				}
				<-ticker.C
			}
		}()
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", homeHandler())
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	mux.Handle("/probe", probeHandler(timeout))

	s := &http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	if err := s.ListenAndServe(); err != nil {
		panic(err)
	}
}

func getEnv(key string, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		var n int
		_, err := fmt.Sscanf(v, "%d", &n)
		if err == nil {
			return n
		}
	}
	return def
}
