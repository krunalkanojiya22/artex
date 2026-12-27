package notify

import (
	"strings"
	"testing"
)

// This file guards the English output of the email body and HTML template (F4 ③). If the labels in html.go
// or the validation errors in email.go regress to Chinese, these tests catch it.
// The helpers hasHan and assertEnglish are defined in notify_localized_test.go (same package).
//
// All data (title, type, asset, overview) is ASCII, so the "zero CJK in the whole output" assertion
// catches only skeleton-label regressions, not content.

// TestHTMLItemLabelsEnglish turns on every label branch of a single-item email body and checks that
// the skeleton is English and contains no Chinese characters.
func TestHTMLItemLabelsEnglish(t *testing.T) {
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
	out := htmlBody(m, 0)
	if hasHan(out) {
		t.Errorf("email body still contains Chinese characters:\n%s", out)
	}
	for _, want := range []string{
		"Status change", "Type", "Asset", "Overview", "View details", "View all on the platform",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("email body is missing the %q label:\n%s", want, out)
		}
	}
}

// TestHTMLBatchIntroEnglish checks that both branches of the digest header (with and without the time window)
// render in English.
func TestHTMLBatchIntroEnglish(t *testing.T) {
	items := []Item{{Name: "a", Severity: "high"}, {Name: "b", Severity: "low"}}

	withWindow := htmlBatchIntro(Message{Batch: true, WindowMinutes: 30, Items: items})
	assertEnglish(t, "htmlBatchIntro(window)", withWindow)
	for _, want := range []string{"2 new vulnerabilities in the last 30 minutes"} {
		if !strings.Contains(withWindow, want) {
			t.Errorf("windowed header must contain %q: %q", want, withWindow)
		}
	}

	noWindow := htmlBatchIntro(Message{Batch: true, WindowMinutes: 0, Items: items})
	assertEnglish(t, "htmlBatchIntro(no window)", noWindow)
	if !strings.Contains(noWindow, "2 new vulnerabilities") {
		t.Errorf("header without a window must contain %q: %q", "2 new vulnerabilities", noWindow)
	}
	if strings.Contains(noWindow, "minutes") {
		t.Errorf("no window was set but 'minutes' appeared: %q", noWindow)
	}
}

// TestEmailValidateEnglish checks that the four SMTP config validation errors are English, and that each
// error names the field at fault. These messages are shown directly to the user configuring a channel.
func TestEmailValidateEnglish(t *testing.T) {
	cases := []struct {
		name   string
		cfg    map[string]any
		substr string
	}{
		{"server address missing", map[string]any{"port": float64(25), "from": "a@b.c", "to": []any{"d@e.f"}}, "SMTP"},
		{"port out of range", map[string]any{"host": "h"}, "port"},
		{"sender missing", map[string]any{"host": "h", "port": float64(25), "to": []any{"d@e.f"}}, "sender"},
		{"recipient missing", map[string]any{"host": "h", "port": float64(25), "from": "a@b.c"}, "recipient"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := (emailChannel{}).Validate(tc.cfg)
			if err == nil {
				t.Fatalf("validation must fail: %v", tc.cfg)
			}
			assertEnglish(t, "Validate("+tc.name+")", err.Error())
			if !strings.Contains(err.Error(), tc.substr) {
				t.Errorf("error message must contain %q, got %q", tc.substr, err.Error())
			}
		})
	}
}
