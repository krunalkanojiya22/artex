package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// This file guards the English output of the telegram, webhook, and shared HTTP transport layers (F4 ④⑤).
// It catches regressions to Chinese in telegram message labels and batch titles, webhook validation errors,
// HTTP transport errors, and validateHTTPURL (shared by five channels). The helpers hasHan and assertEnglish are in
// notify_localized_test.go (same package).
//
// All data (title, type, asset, overview) is ASCII, so the "zero CJK in the whole output" assertion
// catches only skeleton-label regressions, not content.

// TestTelegramItemLabelsEnglish turns on every label branch of a single Telegram message and checks that the
// skeleton is English and contains no Chinese characters.
func TestTelegramItemLabelsEnglish(t *testing.T) {
	useEnglishLabels(t)
	m := Message{
		HomeURL: "https://example.com/panel",
		Items: []Item{{
			Name:       "sqli-login", // Title() = Name
			VulnClass:  "injection",  // must differ from Title() so the type line renders
			Severity:   "high",
			Summary:    "login form is injectable",
			Assets:     []string{"host-a.example.com"},
			DetailURL:  "https://example.com/f/1",
			FromStatus: "pending", // IsStatusChange()=true → status-change line
			ToStatus:   "fixed",
		}},
	}
	out, kept := telegramHTML(m)
	if kept != 1 {
		t.Fatalf("a single message must report 1, got %d", kept)
	}
	if hasHan(out) {
		t.Errorf("Telegram body still contains Chinese characters:\n%s", out)
	}
	for _, want := range []string{"Status change", "Type", "Asset", "Overview", "View details"} {
		if !strings.Contains(out, want) {
			t.Errorf("Telegram body is missing the %q label:\n%s", want, out)
		}
	}
}

// TestTelegramBatchTitleEnglish checks that the overflow and time-window branches of the digest title render
// in English. The text must match markdownTitle character for character, so channels do not mix languages.
func TestTelegramBatchTitleEnglish(t *testing.T) {
	useEnglishLabels(t)
	items := []Item{{Name: "a", Severity: "high"}, {Name: "b", Severity: "low"}}

	// Overflow plus time window: summary, total count, first N, remaining, next message, last N minutes.
	over := telegramBatchTitle(Message{WindowMinutes: 30}, items, 5)
	assertEnglish(t, "telegramBatchTitle(overflow)", over)
	for _, want := range []string{"Vulnerability summary · 5 total", "first 2 only", "remaining 3", "next message", "Last 30 minutes"} {
		if !strings.Contains(over, want) {
			t.Errorf("overflow title must contain %q: %q", want, over)
		}
	}

	// No overflow and no time window: there must be no next-message notice.
	full := telegramBatchTitle(Message{}, items, 2)
	assertEnglish(t, "telegramBatchTitle(full)", full)
	if !strings.Contains(full, "Vulnerability summary · 2 total") {
		t.Errorf("full title must contain 'Vulnerability summary · 2 total': %q", full)
	}
	if strings.Contains(full, "next message") {
		t.Errorf("nothing overflowed but a 'next message' notice was added: %q", full)
	}
}

// TestTelegramValidateEnglish checks that the required-field errors are English and say which field is empty.
// The technical terms Bot Token and Chat ID are kept as they are.
func TestTelegramValidateEnglish(t *testing.T) {
	if err := (telegramChannel{}).Validate(map[string]any{}); err == nil {
		t.Fatal("a missing bot_token must fail validation")
	} else {
		assertEnglish(t, "telegram Validate(bot_token)", err.Error())
		if !strings.Contains(err.Error(), "Bot Token") {
			t.Errorf("the missing Bot Token must be reported: %q", err.Error())
		}
	}
	if err := (telegramChannel{}).Validate(map[string]any{"bot_token": "t"}); err == nil {
		t.Fatal("a missing chat_id must fail validation")
	} else {
		assertEnglish(t, "telegram Validate(chat_id)", err.Error())
		if !strings.Contains(err.Error(), "Chat ID") {
			t.Errorf("the missing Chat ID must be reported: %q", err.Error())
		}
	}
}

// TestWebhookValidateEnglish checks that the three generic-webhook validation errors are English and each
// names the cause of the problem.
func TestWebhookValidateEnglish(t *testing.T) {
	if err := (webhookChannel{}).Validate(map[string]any{}); err == nil {
		t.Fatal("a missing url must fail validation")
	} else {
		assertEnglish(t, "webhook Validate(url)", err.Error())
		if !strings.Contains(err.Error(), "target URL") {
			t.Errorf("the missing target URL must be reported: %q", err.Error())
		}
	}
	// Unsupported method: English plus the list of allowed methods.
	if err := (webhookChannel{}).Validate(map[string]any{"url": "https://example.com/hook", "method": "DELETE"}); err == nil {
		t.Fatal("DELETE must fail validation")
	} else {
		assertEnglish(t, "webhook Validate(method)", err.Error())
		if !strings.Contains(err.Error(), "GET/POST/PUT/PATCH") {
			t.Errorf("the list of allowed methods must be reported: %q", err.Error())
		}
	}
	// Template syntax error: English (the wrapped cause is a Go template error, which contains no Han).
	if err := (webhookChannel{}).Validate(map[string]any{"url": "https://example.com/hook", "body_template": "{{"}); err == nil {
		t.Fatal("a broken template must fail validation")
	} else {
		assertEnglish(t, "webhook Validate(template)", err.Error())
		if !strings.Contains(err.Error(), "template") {
			t.Errorf("the error must indicate it is a template error: %q", err.Error())
		}
	}
}

// TestValidateHTTPURLEnglish checks that the URL validation helper shared by five channels (telegram, webhook,
// dingtalk, feishu, wecom) returns English errors. If this helper stayed Chinese, it would mix with the English
// prefixes of the other messages.
func TestValidateHTTPURLEnglish(t *testing.T) {
	// Unsupported scheme.
	if err := validateHTTPURL("ftp://example.com/x"); err == nil {
		t.Fatal("the ftp scheme must be rejected")
	} else {
		assertEnglish(t, "validateHTTPURL(scheme)", err.Error())
		if !strings.Contains(err.Error(), "http") {
			t.Errorf("the supported schemes (http/https) must be reported: %q", err.Error())
		}
	}
	// No host name.
	if err := validateHTTPURL("http://"); err == nil {
		t.Fatal("an address with no host must be rejected")
	} else {
		assertEnglish(t, "validateHTTPURL(host)", err.Error())
	}
}

// TestHTTPLocalTargetBlockedEnglish checks that the blocked local/link-local address error is English and
// names the way around it (the environment variable).
func TestHTTPLocalTargetBlockedEnglish(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "") // explicitly off, so the blocking path is taken
	err := blockInternalDial("tcp", "127.0.0.1:25", nil)
	if err == nil {
		t.Fatal("a local address must be blocked by default")
	}
	assertEnglish(t, "blockInternalDial", err.Error())
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("the block error must name the override (%s): %q", AllowLocalTargetsEnv, err.Error())
	}
}

// TestHTTPRedactHelpersEnglish checks that the redaction placeholder for addresses and the "unknown error"
// branch of transport-error redaction are English.
func TestHTTPRedactHelpersEnglish(t *testing.T) {
	if got := redactRequestTarget(""); !strings.Contains(got, "cannot be parsed") {
		t.Errorf("an unparseable address must yield the English placeholder, got %q", got)
	}
	// Branch where *url.Error has Err == nil.
	got := redactTransportError(&url.Error{Op: "Get", URL: "http://api.example", Err: nil})
	if hasHan(got) {
		t.Errorf("the redacted transport error still contains Chinese characters: %q", got)
	}
	if !strings.Contains(got, "unknown error") {
		t.Errorf("when Err is nil the result must be 'unknown error', got %q", got)
	}
}

// TestHTTPStatusErrorsEnglish uses a real doJSON round trip to check that the user-facing errors for status
// classes (rejected / server error / rate-limited) are English. Sending to 127.0.0.1 httptest is blocked by
// default, so this test explicitly allows it.
func TestHTTPStatusErrorsEnglish(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")
	cases := []struct {
		code int
		want string
	}{
		{http.StatusForbidden, "rejected the request"},
		{http.StatusInternalServerError, "returned an error"},
		{http.StatusTooManyRequests, "rate-limited the request"},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.code)
			_, _ = w.Write([]byte("body"))
		}))
		_, err := doJSON(context.Background(), http.MethodPost, srv.URL, nil, map[string]any{"a": 1})
		srv.Close()
		if err == nil {
			t.Fatalf("HTTP %d must be an error", tc.code)
		}
		assertEnglish(t, "doJSON(HTTP status)", err.Error())
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("the HTTP %d error must contain %q, got %q", tc.code, tc.want, err.Error())
		}
	}
}
