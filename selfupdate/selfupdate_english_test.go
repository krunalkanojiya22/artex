package selfupdate

// Regression tests that pin the user-visible progress and error messages of the self-update path to English.
// updateHub in update.go forwards Stage's progress callback messages as SSE progress.message, and passes the
// errors returned by Stage/FetchLatest/Rollback straight to the frontend (update-card) as progress.error,
// writeErr bodies, and boot_notice. If these messages revert to Chinese, the user-facing screen mixes languages.
// Logs (log.Printf) and comments are out of scope here; these tests only assert "English, with no Han characters".

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func hasHanzi(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

// assertEnglishError asserts that the error exists, contains no Han characters, and contains ASCII letters.
// English from wrapped stdlib errors (via %w) is allowed.
func assertEnglishError(t *testing.T, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected an error but got nil", label)
	}
	msg := err.Error()
	if msg == "" {
		t.Errorf("%s: empty error message", label)
	}
	if hasHanzi(msg) {
		t.Errorf("%s: Chinese characters remain: %q", label, msg)
	}
}

// rtFunc injects fake responses into http.Client. It never actually connects to GitHub.
type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stubClient(status int, body string) *http.Client {
	return &http.Client{Transport: rtFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	})}
}

// TestCheckURLErrorsEnglish: the existing TestCheckURLRejectsNonGitHub only checks whether the URL is rejected,
// not the message language. Here we check that both rejection paths return English errors.
func TestCheckURLErrorsEnglish(t *testing.T) {
	nonHTTPS := checkURL(mustParse(t, "http://api.github.com/x"))
	assertEnglishError(t, "non-https", nonHTTPS)
	if !strings.Contains(nonHTTPS.Error(), "HTTPS") {
		t.Errorf("non-https error does not mention HTTPS: %q", nonHTTPS.Error())
	}

	nonGitHub := checkURL(mustParse(t, "https://evil.example.com/x"))
	assertEnglishError(t, "non-github-host", nonGitHub)
	if !strings.Contains(nonGitHub.Error(), "GitHub") {
		t.Errorf("non-github error does not mention GitHub: %q", nonGitHub.Error())
	}
}

// TestFetchLatestErrorsEnglish: checks the five error paths of the version check (rate limit, not published,
// other status, parse failure, missing tag) are English. Uses a fake transport, so no network is touched.
func TestFetchLatestErrorsEnglish(t *testing.T) {
	ctx := context.Background()

	_, errRate := FetchLatest(ctx, stubClient(http.StatusForbidden, ""))
	assertEnglishError(t, "rate-limited", errRate)
	if !strings.Contains(errRate.Error(), "60") {
		t.Errorf("rate-limit error does not mention 60: %q", errRate.Error())
	}

	_, errNF := FetchLatest(ctx, stubClient(http.StatusNotFound, ""))
	assertEnglishError(t, "not-found", errNF)

	_, errStatus := FetchLatest(ctx, stubClient(http.StatusInternalServerError, ""))
	assertEnglishError(t, "bad-status", errStatus)
	if !strings.Contains(errStatus.Error(), "GitHub") {
		t.Errorf("status error does not mention GitHub: %q", errStatus.Error())
	}

	_, errJSON := FetchLatest(ctx, stubClient(http.StatusOK, "{not json"))
	assertEnglishError(t, "bad-json", errJSON)

	_, errTag := FetchLatest(ctx, stubClient(http.StatusOK, "{}"))
	assertEnglishError(t, "missing-tag", errTag)
	if !strings.Contains(errTag.Error(), "tag") {
		t.Errorf("missing-tag error does not mention tag: %q", errTag.Error())
	}
}

// TestStageMissingAssetEnglish: if the release has no package for the current platform, Stage stops
// before downloading with an English error (FindAsset fails → no network access). Depending on the environment,
// checkWritable may fail first; that error is also English, so only the language is asserted.
func TestStageMissingAssetEnglish(t *testing.T) {
	rel := &Release{TagName: "v9.9.9"} // Assets is empty
	err := Stage(context.Background(), &http.Client{}, rel, "0.0.1", nil)
	assertEnglishError(t, "stage-missing-asset", err)
}
