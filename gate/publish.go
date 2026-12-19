package gate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// CommentTarget is the pull request (GitHub) or merge request (GitLab) the gate comments on.
type CommentTarget struct {
	Kind    string // github | gitlab
	APIURL  string // https://api.github.com, or GitLab's CI_API_V4_URL
	Token   string // never printed
	Repo    string // GitHub owner/name, or GitLab project ID
	Number  int    // pull request number or merge request IID
	Display string // "pull request #12" / "merge request !12"
}

// DetectCommentTarget reads the CI environment. It returns nil and a reason when the run is not
// for a pull request or merge request, or when no token is available.
//
// GitHub Actions: GITHUB_TOKEN (or WIDEOWL_GITHUB_TOKEN) with pull-requests: write, on
// pull_request events. GitLab CI: WIDEOWL_GITLAB_TOKEN (a project access token with the api scope;
// the job token cannot write notes) in merge request pipelines.
func DetectCommentTarget(getenv func(string) string) (*CommentTarget, string) {
	switch {
	case getenv("GITHUB_ACTIONS") == "true":
		ev := getenv("GITHUB_EVENT_NAME")
		if ev != "pull_request" && ev != "pull_request_target" {
			return nil, "not a pull_request event (" + ev + ")"
		}
		tok := strings.TrimSpace(getenv("WIDEOWL_GITHUB_TOKEN"))
		if tok == "" {
			tok = strings.TrimSpace(getenv("GITHUB_TOKEN"))
		}
		if tok == "" {
			return nil, "GITHUB_TOKEN is not set (pass github.token and grant pull-requests: write)"
		}
		b, err := os.ReadFile(getenv("GITHUB_EVENT_PATH"))
		if err != nil {
			return nil, "cannot read the event payload (GITHUB_EVENT_PATH)"
		}
		var payload struct {
			PullRequest struct {
				Number int `json:"number"`
			} `json:"pull_request"`
		}
		if json.Unmarshal(b, &payload) != nil || payload.PullRequest.Number <= 0 {
			return nil, "the event payload has no pull request number"
		}
		api := getenv("GITHUB_API_URL")
		if api == "" {
			api = "https://api.github.com"
		}
		repo := getenv("GITHUB_REPOSITORY")
		if strings.Count(repo, "/") != 1 {
			return nil, "GITHUB_REPOSITORY is not owner/name"
		}
		return &CommentTarget{Kind: "github", APIURL: api, Token: tok, Repo: repo, Number: payload.PullRequest.Number,
			Display: fmt.Sprintf("pull request #%d", payload.PullRequest.Number)}, ""
	case getenv("GITLAB_CI") == "true":
		iid, err := strconv.Atoi(getenv("CI_MERGE_REQUEST_IID"))
		if err != nil || iid <= 0 {
			return nil, "not a merge request pipeline (CI_MERGE_REQUEST_IID is not set)"
		}
		tok := strings.TrimSpace(getenv("WIDEOWL_GITLAB_TOKEN"))
		if tok == "" {
			return nil, "WIDEOWL_GITLAB_TOKEN is not set (a project access token with the api scope; the job token cannot write notes)"
		}
		proj := getenv("CI_PROJECT_ID")
		if proj == "" || getenv("CI_API_V4_URL") == "" {
			return nil, "CI_PROJECT_ID or CI_API_V4_URL is not set"
		}
		return &CommentTarget{Kind: "gitlab", APIURL: getenv("CI_API_V4_URL"), Token: tok, Repo: proj, Number: iid,
			Display: fmt.Sprintf("merge request !%d", iid)}, ""
	}
	return nil, "not running in GitHub Actions or GitLab CI"
}

// maxCommentBytes stays under GitHub's 65,536-character comment limit.
const maxCommentBytes = 60000

// PublishComment creates or updates the gate's comment. With createIfMissing false, it only
// updates an existing comment (so a clean pull request gets no new comment). It returns
// "created", "updated" or "skipped".
func PublishComment(ctx context.Context, hc *http.Client, t CommentTarget, marker, body string, createIfMissing bool) (string, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	base, err := ValidateAPIURL(t.APIURL)
	if err != nil {
		return "", fmt.Errorf("%s API URL: %w", t.Kind, err)
	}
	if len(body) > maxCommentBytes {
		cut := truncate(body, maxCommentBytes)
		body = cut + "\n\n_The report was shortened to fit a comment; the job log and the JSON report have all of it._\n"
	}
	var list, item string
	switch t.Kind {
	case "github":
		list = fmt.Sprintf("%s/repos/%s/issues/%d/comments", base, t.Repo, t.Number)
		item = base + "/repos/" + t.Repo + "/issues/comments/%d"
	case "gitlab":
		list = fmt.Sprintf("%s/projects/%s/merge_requests/%d/notes", base, url.PathEscape(t.Repo), t.Number)
		item = list + "/%d"
	default:
		return "", errors.New("unknown comment target")
	}
	existing := int64(0)
	for page := 1; page <= 30 && existing == 0; page++ {
		u := fmt.Sprintf("%s?per_page=100&page=%d", list, page)
		if t.Kind == "gitlab" {
			u += "&sort=asc&order_by=created_at"
		}
		var comments []struct {
			ID     int64  `json:"id"`
			Body   string `json:"body"`
			System bool   `json:"system"`
		}
		if err := t.do(ctx, hc, http.MethodGet, u, nil, &comments); err != nil {
			return "", err
		}
		for _, c := range comments {
			if !c.System && strings.HasPrefix(c.Body, marker) {
				existing = c.ID
				break
			}
		}
		if len(comments) < 100 {
			break
		}
	}
	payload := map[string]string{"body": body}
	if existing != 0 {
		method := http.MethodPatch
		if t.Kind == "gitlab" {
			method = http.MethodPut
		}
		err := t.do(ctx, hc, method, fmt.Sprintf(item, existing), payload, nil)
		if err == nil {
			return "updated", nil
		}
		// Someone else's comment that starts with the marker cannot be edited with this token:
		// post a new one rather than let it hide the result.
		if cerr := t.do(ctx, hc, http.MethodPost, list, payload, nil); cerr != nil {
			return "", err
		}
		return "created", nil
	}
	if !createIfMissing {
		return "skipped", nil
	}
	return "created", t.do(ctx, hc, http.MethodPost, list, payload, nil)
}

func (t CommentTarget) do(ctx context.Context, hc *http.Client, method, u string, in, out any) error {
	var rd io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if t.Kind == "github" {
		req.Header.Set("Authorization", "Bearer "+t.Token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	} else {
		req.Header.Set("PRIVATE-TOKEN", t.Token)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "wideowl-gate")
	res, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %s", method, t.Display, strings.ReplaceAll(err.Error(), t.Token, "***"))
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if res.StatusCode/100 != 2 {
		hint := ""
		switch {
		case res.StatusCode == 401:
			hint = " (the token is invalid or expired)"
		case res.StatusCode == 403 && t.Kind == "github":
			hint = " (grant the workflow pull-requests: write; pull requests from forks get a read-only token)"
		case res.StatusCode == 403:
			hint = " (the token needs the api scope and at least the Reporter role)"
		case res.StatusCode == 404:
			hint = " (the token cannot see this repository or " + t.Display + ")"
		}
		return fmt.Errorf("commenting on %s: %s answered %d%s", t.Display, t.Kind, res.StatusCode, hint)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("commenting on %s: unexpected answer from %s", t.Display, t.Kind)
		}
	}
	return nil
}
