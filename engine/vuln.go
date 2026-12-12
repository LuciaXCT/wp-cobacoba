package main

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type VulnInfo struct {
	Name            string   `json:"name"`
	CVE             string   `json:"cve"`
	Description     string   `json:"description"`
	AffectedVersion string   `json:"affected_versions"`
	CheckPaths      []string `json:"check_paths"`
	ExploitEndpoint string   `json:"exploit_endpoint"`
	PatchedVersion  string   `json:"patched_version,omitempty"`
	MaxVulnerable   string   `json:"-"`
}

var VulnerablePlugins = map[string]*VulnInfo{
	"tatsu": {
		Name: "Tatsu Builder", CVE: "CVE-2021-25094",
		Description:     "Pre-auth RCE via custom font upload",
		AffectedVersion: "<= 3.3.11", MaxVulnerable: "3.3.11",
		CheckPaths:      []string{"/wp-content/plugins/tatsu/", "/wp-content/plugins/tatsubuilder/"},
		ExploitEndpoint: "/wp-admin/admin-ajax.php?action=add_custom_font",
	},
	"wp_automatic": {
		Name: "WP Automatic", CVE: "CVE-2024-27956",
		Description:     "SQL injection in csv.php leading to admin creation + RCE",
		AffectedVersion: "<= 3.92.0", MaxVulnerable: "3.92.0",
		CheckPaths:      []string{"/wp-content/plugins/wp-automatic/inc/csv.php"},
		ExploitEndpoint: "/wp-content/plugins/wp-automatic/inc/csv.php",
	},
	"breeze": {
		Name: "Breeze Cache", CVE: "N/A (cache misconfig)",
		Description:     "Comment author srcset sideload -> arbitrary file in gravatar cache",
		AffectedVersion: "All (requires 'Host Files Locally')",
		CheckPaths:      []string{"/wp-content/cache/breeze-extra/gravatars/"},
		ExploitEndpoint: "/wp-comments-post.php",
	},
	"ccx": {
		Name: "CCX Plugin", CVE: "CCX 0day",
		Description:     "Hardcoded Negat1ve-Shell uploader in plugin/theme dirs",
		AffectedVersion: "All",
		CheckPaths:      []string{"/wp-content/plugins/ccx/index.php", "/ccx/index.php", "/wp-content/themes/ccx/index.php"},
		ExploitEndpoint: "direct",
	},
	"quick_playground": {
		Name: "Quick Playground", CVE: "CVE-2026-1830",
		Description:     "Unauth arbitrary file upload via wp-json upload_image (sync_code + path traversal)",
		AffectedVersion: "<= 1.3.1", MaxVulnerable: "1.3.1", PatchedVersion: "1.3.2",
		CheckPaths:      []string{"/wp-json/quickplayground/v1/blueprint/default", "/wp-content/plugins/quick-playground/readme.txt"},
		ExploitEndpoint: "/wp-json/quickplayground/v1/upload_image/default",
	},
	"slider_future": {
		Name: "Slider Future", CVE: "CVE-2026-1405",
		Description:     "Unauth arbitrary file upload via wp-json upload-image (image_url fetched server-side)",
		AffectedVersion: "<= 1.0.5", MaxVulnerable: "1.0.5", PatchedVersion: "1.0.6",
		CheckPaths:      []string{"/wp-json/slider-future/v1/upload-image/", "/wp-content/plugins/slider-future/readme.txt"},
		ExploitEndpoint: "/wp-json/slider-future/v1/upload-image/",
	},
	"storychief": {
		Name: "StoryChief", CVE: "CVE-2025-7441",
		Description:     "Unauth arbitrary file upload via storychief webhook",
		AffectedVersion: "<= 1.0.42", MaxVulnerable: "1.0.42",
		CheckPaths:      []string{"/wp-json/storychief/webhook", "/wp-content/plugins/storychief/readme.txt"},
		ExploitEndpoint: "/wp-json/storychief/webhook",
	},
	"bricksforge": {
		Name: "Bricksforge", CVE: "CVE-2026-85097",
		Description:     "Unauth arbitrary file upload via bricksforge form_submit (drops login_admin_*.php)",
		AffectedVersion: "<= 3.1.8.9", MaxVulnerable: "3.1.8.9", PatchedVersion: "3.1.8.10",
		CheckPaths:      []string{"/wp-json/bricksforge/v1/form_submit", "/wp-content/plugins/bricksforge/readme.txt"},
		ExploitEndpoint: "/wp-content/plugins/bricksforge/readme.txt",
	},
	"nikvotia": {
		Name: "Nik Voice Ticketing", CVE: "CVE-2026-143966",
		Description:     "Unauth php upload through the voice-ticket audio field",
		AffectedVersion: "< 1.2.5", MaxVulnerable: "1.2.4", PatchedVersion: "1.2.5",
		CheckPaths:      []string{"/wp-json/nikvotia/v1/submit", "/wp-content/plugins/nik-voice-ticketing/readme.txt"},
		ExploitEndpoint: "/wp-json/nikvotia/v1/submit",
	},
	"contact_form_supsystic": {
		Name: "Contact Form by Supsystic", CVE: "CVE-2026-4257",
		Description:     "Unauth SSTI -> RCE via cfsPreFill GET param (unsandboxed Twig)",
		AffectedVersion: "<= 1.7.36", MaxVulnerable: "1.7.36", PatchedVersion: "1.8.0",
		CheckPaths: []string{
			"/wp-content/plugins/contact-form-by-supsystic/readme.txt",
			"/wp-content/plugins/contact-form-by-supsystic/css/suptablesui.min.css",
		},
		ExploitEndpoint: "?cfsPreFill=1",
	},
}

// probe kinds. "any 200" is not evidence on a host with a soft 404, and a bare
// plugin name in the body is worse: themes ship css class names like .tatsu or
// .breeze, so every soft-404 page "detects" three plugins at once. Each kind
// demands the shape the real file has.
const (
	kindReadme = iota // text/plain readme with a plugin header + version
	kindCSS           // real stylesheet, not an html error page
	kindDir           // directory listing / empty dir
	kindPHP           // php endpoint that must carry an exact marker
	kindREST          // wp-json route that must not be a rest_no_route answer
)

type probe struct {
	Path   string
	Marker string
	Kind   int
}

var vulnProbes = map[string][]probe{
	"tatsu": {
		{Path: "/wp-content/plugins/tatsu/readme.txt", Kind: kindReadme},
		{Path: "/wp-content/plugins/tatsubuilder/readme.txt", Kind: kindReadme},
		{Path: "/wp-content/plugins/tatsu/css/tatsu.css", Kind: kindCSS},
	},
	"wp_automatic": {
		{Path: "/wp-content/plugins/wp-automatic/inc/csv.php", Kind: kindDir},
		{Path: "/wp-content/plugins/wp-automatic/readme.txt", Kind: kindReadme},
	},
	"breeze": {
		{Path: "/wp-content/cache/breeze-extra/gravatars/", Kind: kindDir},
		{Path: "/wp-content/plugins/breeze/readme.txt", Kind: kindReadme},
	},
	"ccx": {
		{Path: "/wp-content/plugins/ccx/index.php", Marker: "Negat1ve Shell", Kind: kindPHP},
		{Path: "/ccx/index.php", Marker: "Negat1ve Shell", Kind: kindPHP},
		{Path: "/wp-content/themes/ccx/index.php", Marker: "Negat1ve Shell", Kind: kindPHP},
	},
	"quick_playground": {
		{Path: "/wp-json/quickplayground/v1/blueprint/default", Kind: kindREST},
		{Path: "/wp-content/plugins/quick-playground/readme.txt", Kind: kindReadme},
	},
	"slider_future": {
		{Path: "/wp-json/slider-future/v1/upload-image/", Kind: kindREST},
		{Path: "/wp-content/plugins/slider-future/readme.txt", Kind: kindReadme},
	},
	"storychief": {
		{Path: "/wp-json/storychief/webhook", Kind: kindREST},
		{Path: "/wp-content/plugins/storychief/readme.txt", Kind: kindReadme},
	},
	"bricksforge": {
		{Path: "/wp-content/plugins/bricksforge/readme.txt", Kind: kindReadme},
	},
	"nikvotia": {
		{Path: "/wp-content/plugins/nik-voice-ticketing/readme.txt", Kind: kindReadme},
	},
	"contact_form_supsystic": {
		{Path: "/wp-content/plugins/contact-form-by-supsystic/readme.txt", Kind: kindReadme},
		{Path: "/wp-content/plugins/contact-form-by-supsystic/css/suptablesui.min.css", Kind: kindCSS},
	},
}

// looksLikeReadme: a real plugin readme is short plain text carrying a plugin
// header and a version line. an html page is never one.
func looksLikeReadme(body string) bool {
	b := strings.ToLower(body)
	if strings.Contains(b, "<html") || strings.Contains(b, "<!doctype") || strings.Contains(b, "<body") {
		return false
	}
	if len(body) > 20000 {
		return false
	}
	hasHeader := strings.Contains(b, "===") || strings.Contains(b, "== ")
	hasVersion := reReadmeVersion.MatchString(b) || strings.Contains(b, "stable tag")
	return hasHeader && hasVersion
}

// restRouteExists: WordPress answers 200 with {"code":"rest_no_route"} for any
// route that does not exist, so a bare 200 on /wp-json/... proves nothing.
func restRouteExists(body string) bool {
	b := strings.ToLower(body)
	for _, dead := range []string{
		"rest_no_route", "no route was found", "rest_forbidden",
		"rest_invalid_handler", "rest_cannot_", "invalid_namespace",
	} {
		if strings.Contains(b, dead) {
			return false
		}
	}
	// a route that really answered either returns data or a plugin-shaped error
	return strings.Contains(b, "{")
}

func looksLikeCSS(body string) bool {
	b := strings.ToLower(body)
	if strings.Contains(b, "<html") || strings.Contains(b, "<!doctype") || strings.Contains(b, "<body") {
		return false
	}
	return strings.Contains(body, "{") && len(body) < 400000
}

// versionLE reports whether a <= b for dotted numeric versions.
func versionLE(a, b string) bool {
	pa, err1 := parseVer(a)
	pb, err2 := parseVer(b)
	if err1 != nil || err2 != nil {
		return false
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return true
}

func parseVer(v string) ([3]int, error) {
	var out [3]int
	parts := strings.Split(strings.TrimSpace(v), ".")
	for i := 0; i < 3 && i < len(parts); i++ {
		n, err := strconv.Atoi(strings.TrimSpace(parts[i]))
		if err != nil {
			return out, err
		}
		out[i] = n
	}
	if len(parts) == 0 {
		return out, strconv.ErrSyntax
	}
	return out, nil
}

var reReadmeVersion = regexp.MustCompile(`(?i)(?:version|stable tag)[\s:]+([0-9]+\.[0-9.]+)`)

func pluginVersion(ctx context.Context, s *Session, base, slug string, timeout time.Duration) string {
	for _, p := range []string{
		"/wp-content/plugins/" + slug + "/readme.txt",
		"/wp-content/plugins/" + slug + "/" + slug + ".php",
	} {
		resp, err := s.Get(ctx, join(base, p), timeout)
		if err != nil || resp.Status != 200 {
			continue
		}
		if m := reReadmeVersion.FindStringSubmatch(resp.Body); m != nil {
			return m[1]
		}
	}
	return ""
}

// ProbeVulnerablePlugins hits cheap liveness paths so a login page alone isn't
// the only signal. Runs the probes for all keys concurrently.
func ProbeVulnerablePlugins(ctx context.Context, s *Session, base string, timeout time.Duration) []string {
	pt := timeout
	if pt > 6*time.Second {
		pt = 6 * time.Second
	}

	// soft-404 baseline: if a path that cannot exist answers 200, a bare 200
	// proves nothing on this host and only markers count.
	soft404 := false
	if r, err := s.doNoRedirect(ctx, "GET", join(base, "/wp-content/plugins/"+randStr(12)+"/readme.txt"), nil, nil, pt); err == nil {
		soft404 = r.Status == 200
	}

	type res struct {
		key string
		hit bool
	}
	ch := make(chan res, len(vulnProbes))
	for key, probes := range vulnProbes {
		go func(key string, probes []probe) {
			for _, pr := range probes {
				r, err := s.doNoRedirect(ctx, "GET", join(base, pr.Path), nil, nil, pt)
				if err != nil {
					continue
				}
				// only a 200 carries signal: 401/403 pages are waf blocks and many
				// of them echo the requested path back, faking every marker at once
				if r.Status != 200 {
					continue
				}
				raw := r.Body
				body := strings.ToLower(raw)
				body = strings.ReplaceAll(body, strings.ToLower(pr.Path), "")
				body = strings.ReplaceAll(body, strings.ToLower(strings.Trim(pr.Path, "/")), "")

				switch pr.Kind {
				case kindReadme:
					if !looksLikeReadme(raw) {
						continue
					}
					ch <- res{key, true}
					return
				case kindCSS:
					if !looksLikeCSS(raw) {
						continue
					}
					ch <- res{key, true}
					return
				case kindREST:
					if !restRouteExists(raw) {
						continue
					}
					ch <- res{key, true}
					return
				case kindPHP:
					if !strings.Contains(body, strings.ToLower(pr.Marker)) {
						continue
					}
					// confirm twice: waf and cloudflare interstitials answer once
					if r2, err := s.doNoRedirect(ctx, "GET", join(base, pr.Path), nil, nil, pt); err != nil ||
						r2.Status != 200 || !strings.Contains(strings.ToLower(r2.Body), strings.ToLower(pr.Marker)) {
						continue
					}
					ch <- res{key, true}
					return
				default:
					if pr.Marker != "" {
						if strings.Contains(body, strings.ToLower(pr.Marker)) {
							ch <- res{key, true}
							return
						}
						continue
					}
					if soft404 {
						continue
					}
					ch <- res{key, true}
					return
				}
			}
			ch <- res{key, false}
		}(key, probes)
	}
	found := []string{}
	for range vulnProbes {
		r := <-ch
		if r.hit {
			found = append(found, r.key)
		}
	}
	return found
}

func ScanCVEs(ctx context.Context, s *Session, base string, plugins []string, timeout time.Duration) []CVEHit {
	hits := []CVEHit{}
	for _, plugin := range plugins {
		info, ok := VulnerablePlugins[plugin]
		if !ok {
			continue
		}
		slug := strings.ReplaceAll(plugin, "_", "-")
		version := pluginVersion(ctx, s, base, slug, timeout)
		vulnerable := false
		if info.MaxVulnerable != "" && version != "" {
			vulnerable = versionLE(version, info.MaxVulnerable)
		} else {
			vulnerable = true
		}
		v := "unknown"
		if version != "" {
			v = version
		}
		h := CVEHit{
			Plugin: plugin, Name: info.Name, CVE: info.CVE, Description: info.Description,
			VersionDetected: v, ExploitEndpoint: info.ExploitEndpoint,
		}
		if vulnerable {
			h.Status = "vulnerable"
		} else {
			h.Status = "patched"
		}
		hits = append(hits, h)
	}
	return hits
}
