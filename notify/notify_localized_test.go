package notify

import (
	"strings"
	"testing"
)

// hasHan reports whether the string contains any CJK unified ideograph.
// If a translated label regresses to Chinese, this check catches it.
func hasHan(s string) bool {
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			return true
		}
	}
	return false
}

// assertEnglish asserts that the label is non-empty and contains no CJK ideographs.
func assertEnglish(t *testing.T, where, got string) {
	t.Helper()
	if got == "" {
		t.Errorf("%s: empty label", where)
	}
	if hasHan(got) {
		t.Errorf("%s: Chinese characters remain: %q", where, got)
	}
}

// useEnglishLabels switches the label language to English for the duration of a test.
// labelLang defaults to "ko" when no language is wired, so the English tests must opt in explicitly.
func useEnglishLabels(t *testing.T) {
	t.Helper()
	prev := Lang
	Lang = func() string { return "en" }
	t.Cleanup(func() { Lang = prev })
}

// TestSeverityLabelEnglish checks that every severity enum renders with an English label.
// Labels are shared by all notification channels (telegram, email, html, markdown, webhook, feishu, dingtalk, wecom),
// so one Chinese label would mix languages across every channel's messages.
func TestSeverityLabelEnglish(t *testing.T) {
	useEnglishLabels(t)
	want := map[string]string{
		"critical": "Critical",
		"high":     "High",
		"medium":   "Medium",
		"low":      "Low",
	}
	for sev, label := range want {
		got := SeverityLabel(sev)
		assertEnglish(t, "SeverityLabel("+sev+")", got)
		if !strings.Contains(got, label) {
			t.Errorf("SeverityLabel(%q)=%q, must contain %q", sev, got, label)
		}
	}
	// An unknown severity is echoed back unchanged (no invented label).
	if got := SeverityLabel("made_up"); got != "made_up" {
		t.Errorf("unknown severity must be echoed unchanged, got %q", got)
	}
}

// TestStatusLabelEnglish checks that all nine handling statuses render in English.
// It must match the UI status.finding namespace (B4a), so status-change messages and the screen do not diverge.
func TestStatusLabelEnglish(t *testing.T) {
	useEnglishLabels(t)
	want := map[string]string{
		"pending":        "Pending",
		"in_progress":    "In progress",
		"confirmed":      "Confirmed",
		"resolved":       "Resolved",
		"fixed":          "Fixed",
		"false_positive": "False positive",
		"ignored":        "Ignored",
		"duplicate":      "Duplicate",
		"risk_accepted":  "Risk accepted",
	}
	for status, label := range want {
		got := StatusLabel(status)
		assertEnglish(t, "StatusLabel("+status+")", got)
		if got != label {
			t.Errorf("StatusLabel(%q)=%q, expected %q", status, got, label)
		}
	}
	// An unknown status is echoed back unchanged (no invented label).
	if got := StatusLabel("weird_status"); got != "weird_status" {
		t.Errorf("unknown status must be echoed unchanged, got %q", got)
	}
}

// TestItemTitlePlaceholder checks that the fallback title for an item with both name and class
// empty is the English placeholder "(unnamed vulnerability)". An empty title is never output.
func TestItemTitlePlaceholder(t *testing.T) {
	got := Item{}.Title()
	if got != "(unnamed vulnerability)" {
		t.Errorf("Item{}.Title() = %q, want %q", got, "(unnamed vulnerability)")
	}
	// A name takes priority; if only the class is set, the class is used (checks the fallback logic).
	if n := (Item{Name: "Login SQLi"}).Title(); n != "Login SQLi" {
		t.Errorf("name-priority logic is broken, got %q", n)
	}
	if v := (Item{VulnClass: "XSS"}).Title(); v != "XSS" {
		t.Errorf("class fallback logic is broken, got %q", v)
	}
}

// TestAssetLineEnglish checks that the asset-list separator and total count are English/ASCII.
// Chinese punctuation (、) and words (等, 个) reappearing would mix languages in the message body.
func TestAssetLineEnglish(t *testing.T) {
	// At or below the limit: list everything with an ASCII comma separator.
	if got := assetLine([]string{"a.example.com", "b.example.com"}, 3); got != "a.example.com, b.example.com" {
		t.Errorf("separator must be an ASCII comma, got %q", got)
	}
	// Above the limit: the first limit items + "etc. (N total)" (N is the full count).
	got := assetLine([]string{"a", "b", "c", "d", "e"}, 2)
	if hasHan(got) {
		t.Errorf("Chinese characters remain in asset list: %q", got)
	}
	if !strings.Contains(got, "(5 total)") {
		t.Errorf("total count 5 must appear as '(5 total)', got %q", got)
	}
}
