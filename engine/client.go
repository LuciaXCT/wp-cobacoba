package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	maxBodyBytes = 4 << 20 // 4 MiB per response, keeps a scan bounded
	dialTimeout  = 12 * time.Second
)

var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
}

// uTLS lets us present a real Chrome ClientHello (JA3/JA4), which is the single
// biggest win over python-requests: most Cloudflare/WAF bot rules key on the
// TLS fingerprint, not the headers.
func chromeDialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	raw, err := (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	cfg := &utls.Config{ServerName: host, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}
	u := utls.UClient(raw, cfg, utls.HelloChrome_Auto)

	// Chrome's real ClientHello advertises h2. net/http can only frame HTTP/1.1 on
	// a utls conn, so drop h2 from ALPN or the server answers in h2 frames and the
	// transport chokes with "malformed HTTP response".
	if err := u.BuildHandshakeState(); err != nil {
		raw.Close()
		return plainDialTLS(ctx, network, addr)
	}
	for _, ext := range u.Extensions {
		if alpn, ok := ext.(*utls.ALPNExtension); ok {
			alpn.AlpnProtocols = []string{"http/1.1"}
		}
	}
	if err := u.HandshakeContext(ctx); err != nil {
		raw.Close()
		return plainDialTLS(ctx, network, addr)
	}
	return u, nil
}

func plainDialTLS(ctx context.Context, network, addr string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
	return tls.DialWithDialer(d, network, net.JoinHostPort(host, "443"), &tls.Config{ServerName: host, InsecureSkipVerify: true})
}

var sharedTransport = &http.Transport{
	DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
	DialTLSContext:        chromeDialTLS,
	MaxIdleConns:          4096,
	MaxIdleConnsPerHost:   64,
	MaxConnsPerHost:       64,
	IdleConnTimeout:       60 * time.Second,
	TLSHandshakeTimeout:   dialTimeout,
	ExpectContinueTimeout: time.Second,
	ForceAttemptHTTP2:     false,
	DisableCompression:    false,
}

// Session is one logical browsing session (own cookie jar) sharing the global
// connection pool, so a 2000-target scan reuses sockets instead of redialing.
type Session struct {
	client *http.Client
	jar    http.CookieJar
	ua     string
}

func NewSession(idx int) *Session {
	jar, _ := cookiejar.New(nil)
	return &Session{
		client: &http.Client{
			Transport: sharedTransport,
			Jar:       jar,
			Timeout:   0, // per-request context controls the deadline
		},
		jar: jar,
		ua:  userAgents[idx%len(userAgents)],
	}
}

type Response struct {
	Status int
	Body   string
	URL    string
	Header http.Header
}

func (r *Response) HeaderGet(k string) string {
	if r == nil || r.Header == nil {
		return ""
	}
	return r.Header.Get(k)
}

func (s *Session) do(ctx context.Context, method, url string, body io.Reader, hdr map[string]string, timeout time.Duration) (*Response, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", s.ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil && len(raw) == 0 {
		return nil, err
	}
	return &Response{
		Status: resp.StatusCode,
		Body:   string(raw),
		URL:    resp.Request.URL.String(),
		Header: resp.Header,
	}, nil
}

func (s *Session) Get(ctx context.Context, url string, timeout time.Duration) (*Response, error) {
	return s.do(ctx, http.MethodGet, url, nil, nil, timeout)
}

func (s *Session) GetRedirect(ctx context.Context, url string, timeout time.Duration, follow bool) (*Response, error) {
	if follow {
		return s.do(ctx, http.MethodGet, url, nil, nil, timeout)
	}
	return s.doNoRedirect(ctx, http.MethodGet, url, nil, nil, timeout)
}

func (s *Session) doNoRedirect(ctx context.Context, method, url string, body io.Reader, hdr map[string]string, timeout time.Duration) (*Response, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, method, url, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", s.ua)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}

	noFollow := &http.Client{
		Transport: sharedTransport,
		Jar:       s.jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := noFollow.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil && len(raw) == 0 {
		return nil, err
	}
	return &Response{Status: resp.StatusCode, Body: string(raw), URL: url, Header: resp.Header}, nil
}

func (s *Session) PostForm(ctx context.Context, url string, form map[string]string, hdr map[string]string, timeout time.Duration) (*Response, error) {
	vals := make([]string, 0, len(form))
	for k, v := range form {
		vals = append(vals, urlEncode(k)+"="+urlEncode(v))
	}
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	for k, v := range hdr {
		h[k] = v
	}
	return s.do(ctx, http.MethodPost, url, strings.NewReader(strings.Join(vals, "&")), h, timeout)
}

func (s *Session) PostRaw(ctx context.Context, url string, body []byte, contentType string, timeout time.Duration) (*Response, error) {
	return s.do(ctx, http.MethodPost, url, strings.NewReader(string(body)),
		map[string]string{"Content-Type": contentType}, timeout)
}

func (s *Session) PostXML(ctx context.Context, url, xmlBody string, timeout time.Duration) (*Response, error) {
	return s.do(ctx, http.MethodPost, url, strings.NewReader(xmlBody),
		map[string]string{"Content-Type": "text/xml"}, timeout)
}

func urlEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		}
	}
	return b.String()
}
