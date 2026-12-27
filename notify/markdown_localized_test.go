package notify

import (
	"strings"
	"testing"
)

// hanFreeItems builds items with no CJK characters (ASCII title, type, and summary only).
// If a label regresses to Chinese, the render output gains CJK characters; because the data has zero CJK,
// the "zero CJK in the whole output" assertion catches label regressions exactly.
func hanFreeItems(n int) []Item {
	items := make([]Item, 0, n)
	for i := 0; i < n; i++ {
		items = append(items, Item{
			FindingID: int64(i + 1),
			Name:      "login-flaw",
			VulnClass: "SQLi",
			Severity:  "high",
			Summary:   "SQL injection via q param",
			Assets:    []string{"a.example.com"},
		})
	}
	return items
}

// TestMarkdownTitleEnglish checks that markdownTitle, which is shared by the markdown-style channels
// (DingTalk, WeCom) and by Feishu, HTML, Telegram, and webhook, renders in English. If any one of
// them regresses to Chinese, the titles of all five channels would mix languages.
func TestMarkdownTitleEnglish(t *testing.T) {
	useEnglishLabels(t)
	// Digest: "Vulnerability summary · N total"
	got := markdownTitle(Message{Batch: true, Items: hanFreeItems(3)})
	assertEnglish(t, "markdownTitle(batch)", got)
	if !strings.Contains(got, "Vulnerability summary") || !strings.Contains(got, "3 total") {
		t.Errorf("digest title must look like 'Vulnerability summary · 3 total', got %q", got)
	}
	// No items: "Vulnerability alert"
	empty := markdownTitle(Message{})
	assertEnglish(t, "markdownTitle(empty)", empty)
	if empty != "Vulnerability alert" {
		t.Errorf("empty message title must be 'Vulnerability alert', got %q", empty)
	}
}

// TestMarkdownBatchIntroEnglish checks that the digest opening (time window, count, overflow notice)
// is in English. The item data has zero CJK, so any CJK in the output means the header regressed.
func TestMarkdownBatchIntroEnglish(t *testing.T) {
	useEnglishLabels(t)
	items := hanFreeItems(3)

	// With a time window: "N new vulnerabilities in the last M minutes"
	win := markdownBatchIntro(Message{Batch: true, WindowMinutes: 30}, items, 3)
	if hasHan(win) {
		t.Errorf("windowed header still contains Chinese characters: %q", win)
	}
	if !strings.Contains(win, "3 new vulnerabilities in the last 30 minutes") {
		t.Errorf("windowed header must read '3 new vulnerabilities in the last 30 minutes', got %q", win)
	}

	// Without a time window: "N new vulnerabilities" (no "minutes")
	noWin := markdownBatchIntro(Message{Batch: true}, items, 3)
	if hasHan(noWin) {
		t.Errorf("header still contains Chinese characters: %q", noWin)
	}
	if !strings.Contains(noWin, "3 new vulnerabilities") || strings.Contains(noWin, "minutes") {
		t.Errorf("header without a window must be '3 new vulnerabilities' (no 'minutes'), got %q", noWin)
	}

	// Partial batch: "(this message shows only the first N; the remaining M will follow in the next message)"
	trunc := markdownBatchIntro(Message{Batch: true, WindowMinutes: 30}, items, 5)
	if hasHan(trunc) {
		t.Errorf("overflow notice still contains Chinese characters: %q", trunc)
	}
	for _, want := range []string{"first 3", "remaining 2", "next message"} {
		if !strings.Contains(trunc, want) {
			t.Errorf("overflow notice must contain %q, got %q", want, trunc)
		}
	}
}

// TestWriteItemLabelsEnglish checks that the single-item detail render (the markdown shared path across
// three channels) uses English field labels (status change, type, asset, overview) and a detail link.
func TestWriteItemLabelsEnglish(t *testing.T) {
	useEnglishLabels(t)
	it := Item{
		Name:       "login-flaw",
		VulnClass:  "SQLi",
		Severity:   "high",
		Summary:    "SQL injection via q param",
		Assets:     []string{"a.example.com"},
		DetailURL:  "https://platform.example/finding/1",
		FromStatus: "pending",
		ToStatus:   "fixed",
	}
	var b strings.Builder
	writeItem(&b, it, "", true)
	got := b.String()

	assertEnglish(t, "writeItem(single)", got)
	for _, want := range []string{
		"**Status change**: Pending → Fixed",
		"**Type**: SQLi",
		"**Asset**: a.example.com",
		"**Overview**: SQL injection via q param",
		"[View details](https://platform.example/finding/1)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("single-item render must contain %q:\n%s", want, got)
		}
	}
}

// TestMarkdownBodyFooterEnglish checks that the platform entry link at the end of a digest body
// is in English. It is attached only when HomeURL is set.
func TestMarkdownBodyFooterEnglish(t *testing.T) {
	useEnglishLabels(t)
	m := Message{Batch: true, HomeURL: "https://platform.example", Items: hanFreeItems(2)}
	body, kept := markdownBody(m, 0)
	if kept != 2 {
		t.Fatalf("with no limit (0) all 2 items must be included, got %d", kept)
	}
	if !strings.Contains(body, "[View all on the platform](https://platform.example)") {
		t.Errorf("body must end with a 'View all on the platform' link:\n%s", body)
	}
}
