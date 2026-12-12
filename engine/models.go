package main

import "time"

var Colors = map[string]string{
	"success": "#00ff88", "woocommerce": "#ffaa00", "wp_file_manager": "#ff6600",
	"plugin_install": "#00ffaa", "theme_editor": "#cc00ff", "add_page": "#00ffff",
	"add_post": "#00aaff", "shell_uploaded": "#ff00ff", "cve_vulnerable": "#ff0044",
	"failed": "#ff0044", "invalid": "#888888", "error": "#ff0000",
	"forbidden": "#ff0088", "xmlrpc": "#ffff00", "user_enum": "#00ffcc",
}

// CheckRequest mirrors the python API so the existing frontend keeps working.
type CheckRequest struct {
	Target       string `json:"target"`
	Timeout      int    `json:"timeout"`
	CheckPlugins *bool  `json:"check_plugins"`
	CheckCVEs    *bool  `json:"check_cves"`
	BruteXMLRPC  bool   `json:"brute_xmlrpc"`
}

type BatchRequest struct {
	Targets      []string `json:"targets"`
	Timeout      int      `json:"timeout"`
	CheckPlugins *bool    `json:"check_plugins"`
	CheckCVEs    *bool    `json:"check_cves"`
	BruteXMLRPC  bool     `json:"brute_xmlrpc"`
	Concurrency  int      `json:"concurrency"`
}

type ExploitRequest struct {
	Target      string `json:"target"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	ExploitType string `json:"exploit_type"`
	Payload     string `json:"payload"`
	Cmd         string `json:"cmd"`
	Page        string `json:"page"`
}

type ShellUploadRequest struct {
	Target    string `json:"target"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	ShellName string `json:"shell_name"`
}

type CVEHit struct {
	Plugin          string `json:"plugin"`
	Name            string `json:"name"`
	CVE             string `json:"cve"`
	Description     string `json:"description,omitempty"`
	VersionDetected string `json:"version_detected,omitempty"`
	ExploitEndpoint string `json:"exploit_endpoint,omitempty"`
	Status          string `json:"status"`
}

type CheckResult struct {
	Target          string   `json:"target"`
	URL             string   `json:"url"`
	Username        string   `json:"username"`
	Password        string   `json:"password"`
	Status          string   `json:"status"`
	Color           string   `json:"color"`
	Capabilities    []string `json:"capabilities"`
	PluginsDetected []string `json:"plugins_detected"`
	CVEs            []CVEHit `json:"cves"`
	ResponseTime    float64  `json:"response_time"`
	Timestamp       string   `json:"timestamp"`
	WPVersion       string   `json:"wp_version,omitempty"`
	Error           string   `json:"error,omitempty"`
	ErrorType       string   `json:"error_type,omitempty"`
	LoginURL        string   `json:"login_url,omitempty"`
	WAF             string   `json:"waf,omitempty"`
	UsersFound      []string `json:"users_found"`
	XMLRPCEnabled   bool     `json:"xmlrpc_enabled"`
	ShellURL        string   `json:"shell_url,omitempty"`
}

type ExploitResult struct {
	Success       bool             `json:"success"`
	CVE           string           `json:"cve,omitempty"`
	ShellURL      string           `json:"shell_url,omitempty"`
	ShellUploaded bool             `json:"shell_uploaded,omitempty"`
	Output        string           `json:"output,omitempty"`
	Error         string           `json:"error,omitempty"`
	Version       string           `json:"version,omitempty"`
	Field         string           `json:"field,omitempty"`
	BackdoorPath  string           `json:"backdoor_path,omitempty"`
	Cmd           string           `json:"cmd,omitempty"`
	Note          string           `json:"note,omitempty"`
	Checked       string           `json:"checked,omitempty"`
	TriggerStatus int              `json:"trigger_status,omitempty"`
	HTTP          int              `json:"http,omitempty"`
	CredsUser     string           `json:"username,omitempty"`
	CredsPass     string           `json:"password,omitempty"`
	Attempts      []map[string]any `json:"attempts,omitempty"`
}

func nowStamp() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
}
