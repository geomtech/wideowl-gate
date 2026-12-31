package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// APIError is a request the API refused or that could not be completed (exit code 3).
type APIError struct {
	Status int    // HTTP status, 0 for a network failure
	Detail string // the problem's detail or a description of the failure
	Path   string
}

func (e *APIError) Error() string {
	if e.Status == 0 {
		return fmt.Sprintf("cannot reach the WideOwl API (%s): %s", e.Path, e.Detail)
	}
	hint := ""
	switch e.Status {
	case http.StatusUnauthorized:
		hint = " Check WIDEOWL_API_KEY: the key may be wrong, expired or revoked."
	case http.StatusForbidden:
		hint = " The API key needs the data:read scope."
	case http.StatusNotFound:
		hint = " Check the organization, product and release IDs and that the API key belongs to that organization."
	case http.StatusTooManyRequests:
		hint = " The API key's rate limit was reached."
	}
	return fmt.Sprintf("the WideOwl API answered %d for %s: %s.%s", e.Status, e.Path, strings.TrimSuffix(e.Detail, "."), hint)
}

// TimeoutError is a run that hit its deadline (exit code 4).
type TimeoutError struct{ Msg string }

func (e *TimeoutError) Error() string { return e.Msg }

// Client calls the WideOwl REST API with an API key.
type Client struct {
	BaseURL    string // e.g. https://app.wideowl.com/api (without /v1)
	APIKey     string
	UserAgent  string
	HTTP       *http.Client
	RequestTTL time.Duration // per attempt; default 30s
	MaxRetries int           // for network errors, 429 and 5xx; default 4
	// Sleep waits between attempts (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// get decodes the JSON answer of GET BaseURL+path into out. It retries network errors, 429 and 5xx
// with exponential backoff (honoring Retry-After) until MaxRetries or the context's deadline.
func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	ttl, retries, sleep := c.RequestTTL, c.MaxRetries, c.Sleep
	if ttl == 0 {
		ttl = 30 * time.Second
	}
	if retries == 0 {
		retries = 4
	}
	if sleep == nil {
		sleep = sleepCtx
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{}
	}
	u := c.BaseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	var last error
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return deadline(path, last)
		}
		wait, err := c.once(ctx, hc, ttl, u, path, out)
		if err == nil {
			return nil
		}
		last = err
		var ae *APIError
		retryable := errors.As(err, &ae) && (ae.Status == 0 || ae.Status == http.StatusTooManyRequests || ae.Status >= 500)
		if !retryable || attempt >= retries {
			if ctx.Err() != nil {
				return deadline(path, last)
			}
			return err
		}
		if wait == 0 {
			wait = time.Duration(1<<attempt)*time.Second + time.Duration(rand.Int64N(int64(500*time.Millisecond))) // #nosec G404 -- retry jitter, not a secret
		}
		if err := sleep(ctx, wait); err != nil {
			return deadline(path, last)
		}
	}
}

func deadline(path string, last error) error {
	msg := "the run reached its time limit while calling " + path
	if last != nil {
		msg += " (last error: " + last.Error() + ")"
	}
	return &TimeoutError{Msg: msg}
}

// once performs one attempt and returns the Retry-After delay when the server sent one.
func (c *Client) once(ctx context.Context, hc *http.Client, ttl time.Duration, u, path string, out any) (time.Duration, error) {
	rctx, cancel := context.WithTimeout(ctx, ttl)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, &APIError{Path: path, Detail: err.Error()}
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("Accept", "application/json")
	if c.UserAgent != "" {
		req.Header.Set("User-Agent", c.UserAgent)
	}
	res, err := hc.Do(req)
	if err != nil {
		var ne net.Error
		detail := err.Error()
		if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			detail = fmt.Sprintf("no answer within %s", ttl)
		}
		// Never echo the URL with a possible key; err already omits headers.
		return 0, &APIError{Path: path, Detail: detail}
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return 0, &APIError{Path: path, Detail: "reading the answer: " + err.Error()}
	}
	if res.StatusCode != http.StatusOK {
		var p struct {
			Title  string `json:"title"`
			Detail string `json:"detail"`
		}
		_ = json.Unmarshal(body, &p)
		d := p.Detail
		if d == "" {
			d = p.Title
		}
		if d == "" {
			d = http.StatusText(res.StatusCode)
		}
		var wait time.Duration
		if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s >= 0 && s <= 300 {
			wait = time.Duration(s) * time.Second
		}
		return wait, &APIError{Status: res.StatusCode, Path: path, Detail: d}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return 0, &APIError{Status: res.StatusCode, Path: path, Detail: "unexpected answer: " + err.Error()}
	}
	return 0, nil
}

// Release is the part of the API's Release object the gate reads.
type Release struct {
	ID          string    `json:"id"`
	ProductID   string    `json:"productId"`
	ProductName string    `json:"productName"`
	Version     string    `json:"version"`
	Status      string    `json:"status"`
	ReleasedAt  *string   `json:"releasedAt"`
	CreatedAt   time.Time `json:"createdAt"`
	SBOMCount   int       `json:"sbomCount"`
}

// Summary is the part of the release vulnerability summary the gate reads.
type Summary struct {
	Matching struct {
		State               string     `json:"state"`
		MatchedAt           *time.Time `json:"matchedAt"`
		Components          int        `json:"components"`
		SupportedComponents int        `json:"supportedComponents"`
		PrivateComponents   int        `json:"privateComponents"`
	} `json:"matching"`
}

func (c *Client) org(org string) string { return "/v1/orgs/" + url.PathEscape(org) }

func (c *Client) GetRelease(ctx context.Context, org, id string) (Release, error) {
	var r Release
	err := c.get(ctx, c.org(org)+"/releases/"+url.PathEscape(id), nil, &r)
	return r, err
}

// ListReleases returns the product's releases (the list is not paginated).
func (c *Client) ListReleases(ctx context.Context, org, product string) ([]Release, error) {
	var l struct {
		Items []Release `json:"items"`
	}
	if err := c.get(ctx, c.org(org)+"/products/"+url.PathEscape(product)+"/releases", nil, &l); err != nil {
		return nil, err
	}
	return l.Items, nil
}

// FindRelease looks up one version among the product's releases.
func (c *Client) FindRelease(ctx context.Context, org, product, version string) (*Release, error) {
	items, err := c.ListReleases(ctx, org, product)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].Version == version {
			return &items[i], nil
		}
	}
	return nil, nil
}

// SBOM is the part of the API's Sbom object the gate reads.
type SBOM struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

// ListSBOMs returns the release's SBOM documents.
func (c *Client) ListSBOMs(ctx context.Context, org, release string) ([]SBOM, error) {
	var l struct {
		Items []SBOM `json:"items"`
	}
	err := c.get(ctx, c.org(org)+"/releases/"+url.PathEscape(release)+"/sboms", nil, &l)
	return l.Items, err
}

// GetGraph returns an SBOM's dependency graph (at most 5,000 nodes; Truncated says when cut).
func (c *Client) GetGraph(ctx context.Context, org, sbom string) (Graph, error) {
	var g Graph
	err := c.get(ctx, c.org(org)+"/sboms/"+url.PathEscape(sbom)+"/graph", url.Values{"maxNodes": {"5000"}}, &g)
	return g, err
}

// ErrTooManyComponents is returned by Components when the release has more than maxPages pages.
var ErrTooManyComponents = errors.New("too many components")

// Components returns the components of the release's processed SBOMs, at most maxPages pages of
// 200.
func (c *Client) Components(ctx context.Context, org, release string, maxPages int) ([]Component, error) {
	q := url.Values{"limit": {"200"}}
	var all []Component
	for page := 0; page < maxPages; page++ {
		var l struct {
			Items      []Component `json:"items"`
			NextCursor *string     `json:"nextCursor"`
		}
		if err := c.get(ctx, c.org(org)+"/releases/"+url.PathEscape(release)+"/components", q, &l); err != nil {
			return nil, err
		}
		all = append(all, l.Items...)
		if l.NextCursor == nil || *l.NextCursor == "" {
			return all, nil
		}
		q.Set("cursor", *l.NextCursor)
	}
	return all, ErrTooManyComponents
}

func (c *Client) GetSummary(ctx context.Context, org, release string) (Summary, error) {
	var s Summary
	err := c.get(ctx, c.org(org)+"/releases/"+url.PathEscape(release)+"/vulnerability-summary", nil, &s)
	return s, err
}

// OpenFindings returns every open finding of the release.
func (c *Client) OpenFindings(ctx context.Context, org, release string) ([]Finding, error) {
	q := url.Values{"releaseId": {release}, "status": {"open"}, "limit": {"200"}}
	var all []Finding
	for page := 0; page < 500; page++ {
		var l struct {
			Items      []Finding `json:"items"`
			NextCursor *string   `json:"nextCursor"`
		}
		if err := c.get(ctx, c.org(org)+"/findings", q, &l); err != nil {
			return nil, err
		}
		all = append(all, l.Items...)
		if l.NextCursor == nil || *l.NextCursor == "" {
			return all, nil
		}
		q.Set("cursor", *l.NextCursor)
	}
	return nil, &APIError{Status: http.StatusOK, Path: "/findings", Detail: "more than 100,000 findings; refusing to continue"}
}
