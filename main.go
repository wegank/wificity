package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	defaultProbe = "http://connectivitycheck.gstatic.com/generate_204"
	portalHost   = "10.254.0.254:1000"
	maxPageSize  = 128 << 10
)

var (
	jsRedirect = regexp.MustCompile(`window\.location\s*=\s*["']([^"'<>]+)["']`)
	formAction = regexp.MustCompile(`(?i)<form\s+[^>]*\baction\s*=\s*["']([^"'<>]+)["']`)
	magicToken = regexp.MustCompile(`(?i)\bname\s*=\s*["']magic["']\s+value\s*=\s*["']([0-9a-f]+)["']`)
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "wificity:", err)
		os.Exit(1)
	}
}

func run() error {
	var configPath string
	flag.StringVar(&configPath, "config", "", "Path to the JSON config file")
	flag.StringVar(&configPath, "c", "", "Alias for --config")
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Usage: wificity [--config FILE | -c FILE]")
		fmt.Fprintln(flag.CommandLine.Output(), "By default, reads wificity.json beside the executable.")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 0 {
		return errors.New("positional arguments are unsupported; put settings in the config file")
	}
	if flag.NFlag() != 0 && configPath == "" {
		return errors.New("config path must not be empty")
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	interval, err := time.ParseDuration(cfg.Interval)
	if err != nil || interval <= 0 {
		return errors.New("interval must be a positive duration such as 30s or 1m")
	}
	probe, err := url.Parse(cfg.ProbeURL)
	if err != nil || !isHTTPURL(probe) {
		return errors.New("expected an absolute HTTP or HTTPS probe URL")
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	ctx := context.Background()
	if cfg.Loop {
		if err := cfg.validateCredentials(); err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		fmt.Fprintf(os.Stderr, "Checking internet access every %s.\n", interval)
		loopWifiCity(ctx, interval, func() (bool, error) {
			return checkWifiCity(ctx, client, probe, cfg)
		})
		return nil
	}

	signedIn, err := checkWifiCity(ctx, client, probe, cfg)
	if err != nil {
		return err
	}
	if !signedIn {
		fmt.Println("Internet access is available.")
	}
	return nil
}

func loopWifiCity(ctx context.Context, interval time.Duration, check func() (bool, error)) {
	delay := interval
	maxDelay := max(interval, 5*time.Minute)
	var online bool
	var lastError string
	for ctx.Err() == nil {
		signedIn, err := check()
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			if err.Error() != lastError {
				fmt.Fprintf(os.Stderr, "WifiCity: %v. Retrying in %s.\n", err, delay)
				lastError = err.Error()
			}
			online = false
		} else {
			if !online && !signedIn {
				fmt.Println("Internet access is available.")
			}
			online = true
			lastError = ""
			delay = interval
		}

		if !wait(ctx, delay) {
			return
		}
		if err != nil {
			delay += min(delay, maxDelay-delay)
		}
	}
}

func checkWifiCity(ctx context.Context, client *http.Client, probe *url.URL, cfg *config) (bool, error) {
	check, err := request(ctx, client, http.MethodGet, probe, nil)
	if err != nil {
		return false, fmt.Errorf("connectivity probe failed: %w", err)
	}
	if check.StatusCode == http.StatusNoContent {
		check.Body.Close()
		return false, nil
	}
	target := check.Header.Get("Location")
	if target == "" {
		page, err := readPage(check)
		if err != nil {
			return false, err
		}
		target = capture(jsRedirect, page)
	} else {
		check.Body.Close()
	}
	if target == "" {
		return false, fmt.Errorf("no captive portal redirect (HTTP %d)", check.StatusCode)
	}
	portal, err := probe.Parse(target)
	if err != nil || !isHTTPURL(portal) || portal.Host != portalHost {
		return false, errors.New("refusing a redirect to an unexpected portal")
	}

	login, err := request(ctx, client, http.MethodGet, portal, nil)
	if err != nil {
		return false, errors.New("could not load the portal login form")
	}
	if login.StatusCode != http.StatusOK {
		login.Body.Close()
		return false, fmt.Errorf("could not load the login form (HTTP %d)", login.StatusCode)
	}
	page, err := readPage(login)
	if err != nil {
		return false, err
	}
	magic, action := capture(magicToken, page), capture(formAction, page)
	if magic == "" || action == "" {
		return false, errors.New("the login form is missing a magic token or form action")
	}
	postURL, err := portal.Parse(action)
	if err != nil || !isHTTPURL(postURL) || postURL.Host != portal.Host || postURL.Scheme != portal.Scheme {
		return false, errors.New("refusing a form action outside the expected portal origin")
	}

	if err := cfg.validateCredentials(); err != nil {
		return false, err
	}
	if postURL.Scheme == "http" {
		fmt.Fprintln(os.Stderr, "Warning: this portal sends credentials over unencrypted HTTP.")
	}
	response, err := request(ctx, client, http.MethodPost, postURL, url.Values{
		"4Tredir":  {probe.String()},
		"magic":    {magic},
		"username": {cfg.Username},
		"password": {cfg.Password},
	})
	if err != nil {
		return false, errors.New("the login request failed")
	}
	response.Body.Close()
	switch response.StatusCode {
	case http.StatusOK, http.StatusFound, http.StatusSeeOther:
	default:
		return false, fmt.Errorf("the portal returned HTTP %d", response.StatusCode)
	}

	if !wait(ctx, time.Second) {
		return false, ctx.Err()
	}
	verified, err := request(ctx, client, http.MethodGet, probe, nil)
	if err != nil {
		return false, fmt.Errorf("login was submitted but verification failed: %w", err)
	}
	verified.Body.Close()
	if verified.StatusCode != http.StatusNoContent {
		return false, fmt.Errorf("network still requires authentication (HTTP %d)", verified.StatusCode)
	}
	fmt.Println("WifiCity login succeeded.")
	return true, nil
}

func wait(ctx context.Context, duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func request(ctx context.Context, client *http.Client, method string, target *url.URL, form url.Values) (*http.Response, error) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), body)
	if err != nil {
		return nil, err
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return client.Do(req)
}

func isHTTPURL(u *url.URL) bool {
	return u.Host != "" && u.User == nil && (u.Scheme == "http" || u.Scheme == "https")
}

func readPage(response *http.Response) (string, error) {
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, maxPageSize+1))
	if err != nil {
		return "", fmt.Errorf("read portal response: %w", err)
	}
	if len(data) > maxPageSize {
		return "", errors.New("portal response is too large")
	}
	return string(data), nil
}

func capture(pattern *regexp.Regexp, page string) string {
	if match := pattern.FindStringSubmatch(page); match != nil {
		return html.UnescapeString(match[1])
	}
	return ""
}
