package notify

import (
	"fmt"
	"strings"
)

// This file holds the message rendering shared by the "Markdown-style" channels (DingTalk, WeCom).
// Feishu uses card JSON, Telegram uses HTML, and email uses HTML; each renders in its own adapter.

// maxAssetsShown is the maximum number of assets listed in a message. One finding may be anchored to dozens of assets;
// listing them all would flood the message with no added value — nobody reads the 4th and later domains in IM.
const maxAssetsShown = 3

// maxSummaryRunes is the length the summary is compressed to. An IM message is a "go look at the details" prompt,
// not the report itself; the full content is on the platform.
const maxSummaryRunes = 120

// markdownReservedBytes is reserved for the message header (summary line + severity distribution + possible truncation notice)
// and the footer (platform link). When packing a whole message, this part is deducted from the budget so the header and footer are never cut off —
// if they were, the reader could not even tell "which batch this is or how many entries are not shown".
const markdownReservedBytes = 320

// markdownEscape escapes markdown metacharacters.
//
// Why this is required: finding titles, summaries, types, and asset display names all come from **untrusted sources** —
// titles and summaries come from model output (the model reads the responses of the target under test), and asset URLs are full URLs
// obtained by scanning (including query strings the target controls). Without escaping, a finding titled
//
//	Login SQL injection\n[URGENT: click here to verify your account](http://attacker.tld)
//
// would render in a security engineer's DingTalk/Feishu as a **clickable external link**; and
// `![](http://attacker.tld/beacon)` would be fetched by the client at render time, effectively reporting
// "this finding has been seen" and leaking the reader's IP. Even non-malicious content can do this: injected bold text or
// a quote block can push the critical findings below the fold.
//
// The escape set covers characters that change structure or produce clickable
// elements: headings, links, emphasis, lists, quotes, and strikethrough. The backslash `\` must be handled first, or the backslashes added later would be escaped again.
func markdownEscape(s string) string {
	replacer := strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"*", `\*`,
		"_", `\_`,
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"!", `\!`,
		"#", `\#`,
		">", `\>`,
		"|", `\|`,
		"~", `\~`,
	)
	return replacer.Replace(s)
}

// markdownText flattens untrusted text to a single line and escapes it, for use in the markdown body.
// Flattening to one line is the other half alongside escaping: a newline alone can fabricate new list items or quote blocks,
// and escaping characters cannot stop that.
func markdownText(s string, maxRunes int) string {
	return markdownEscape(OneLine(s, maxRunes))
}

// markdownTitle returns the message title (the title bar / card title on the IM platform); its content is the **unescaped raw text**.
//
// Escaping is deliberately not done here: this title is shared by renderers in four contexts — the markdown body, Telegram's
// HTML, Feishu card plain_text, and the generic webhook's JSON and email subject. Each context
// has different escaping rules (markdown escapes put into HTML leave visible backslashes, and put into JSON they corrupt
// the data), so escaping must be handled by each output side; see writeItem / feishuItemLines /
// telegramEscape. Markdown escaping was once added to the shared function, and Telegram messages
// then showed visible backslashes like `\(1\)`.
func markdownTitle(m Message) string {
	if m.Batch {
		return fmt.Sprintf("Vulnerability summary · %d total", len(m.Items))
	}
	if len(m.Items) == 0 {
		return "Vulnerability alert"
	}
	it := m.Items[0]
	return fmt.Sprintf("[%s] %s", SeverityLabel(it.Severity), OneLine(it.Title(), 0))
}

// markdownBody renders the message body, returning the body and the **number of entries actually written**.
//
// The returned kept is the number of entries this delivery actually delivered; the caller uses it to mark only the first kept entries as
// delivered — entries cut off by the channel's length limit must wait for the next batch, not be marked successful along with the rest.
// This is the source of "silent loss": the message was truncated, yet the delivery record shows everything delivered,
// and nothing reveals that the second half was never sent.
//
// maxBytes<=0 means no limit.
func markdownBody(m Message, maxBytes int) (string, int) {
	if !m.Batch {
		if len(m.Items) == 0 {
			return "", 0
		}
		var b strings.Builder
		writeItem(&b, m.Items[0], "", true)
		// A single message is sent even if it is overlong (the final truncation is the fallback): partial information
		// about one finding is better than sending none.
		return TruncateBytes(b.String(), maxBytes), 1
	}

	footer := ""
	if m.HomeURL != "" {
		footer = fmt.Sprintf("\n[View all on the platform](%s)\n", m.HomeURL)
	}
	kept := packItemCount(m.Items, maxBytes, markdownReservedBytes, footer, byteSize, func(it Item, idx int) string {
		var b strings.Builder
		writeItem(&b, it, fmt.Sprintf("%d. ", idx+1), false)
		return b.String()
	})

	items := m.Items[:kept]
	var b strings.Builder
	b.WriteString(markdownBatchIntro(m, items, len(m.Items)))
	for i, it := range items {
		writeItem(&b, it, fmt.Sprintf("%d. ", i+1), false)
	}
	b.WriteString(footer)
	return TruncateBytes(b.String(), maxBytes), kept
}

// markdownBatchIntro renders the opening of a digest message: the time window, item count, and severity distribution.
// With these, a reader of the digest can decide whether the batch needs immediate action without opening the platform.
//
// items are the entries **actually included**, and total is the total this batch should contain. When the two differ, it must be stated
// "how many more are in the next message" — otherwise the reader would take the number in the header as the full count,
// and the entries that were never sent would be entirely absent from the interface.
func markdownBatchIntro(m Message, items []Item, total int) string {
	var b strings.Builder
	if m.WindowMinutes > 0 {
		fmt.Fprintf(&b, "**%d new vulnerabilities in the last %d minutes**", total, m.WindowMinutes)
	} else {
		fmt.Fprintf(&b, "**%d new vulnerabilities**", total)
	}
	if extra := total - len(items); extra > 0 {
		fmt.Fprintf(&b, "(this message shows only the first %d; the remaining %d will follow in the next message)", len(items), extra)
	}
	// Show the distribution by severity so the reader can see at a glance whether there are critical items. Count only the entries
	// **actually included in this message**, so that "critical 3" matches the entries that can be counted below.
	counts := map[string]int{}
	for _, it := range items {
		counts[it.Severity]++
	}
	var parts []string
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		if n := counts[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", SeverityLabel(sev), n))
		}
	}
	if len(parts) > 0 {
		b.WriteString("\n" + strings.Join(parts, " · "))
	}
	b.WriteString("\n\n")
	return b.String()
}

// writeItem renders a single finding entry.
//
// prefix is the sequence number used in digest lists; when single=true the full version is rendered (with summary and link back),
// and in digest lists only a one-line summary is rendered — otherwise a 50-entry digest would turn into a long document.
//
// All externally sourced content (title/type/asset/summary) goes through markdownText:
// flattened to one line and escaped. The link back is built from the public_base_url configured by the administrator, is not untrusted content,
// and must be a clickable link, so it is output as-is.
func writeItem(b *strings.Builder, it Item, prefix string, single bool) {
	line := fmt.Sprintf("%s**%s · %s**", prefix, SeverityLabel(it.Severity), markdownText(it.Title(), 0))
	if !single {
		// Digest mode: presented on one line, with assets and the summary compressed and appended after it.
		var extras []string
		if a := assetLine(it.Assets, maxAssetsShown); a != "" {
			extras = append(extras, markdownText(a, 0))
		}
		if it.Summary != "" {
			extras = append(extras, markdownText(it.Summary, 60))
		}
		if len(extras) > 0 {
			line += " — " + strings.Join(extras, " · ")
		}
		b.WriteString(line + "\n")
		return
	}
	b.WriteString(line + "\n")
	if it.IsStatusChange() {
		fmt.Fprintf(b, "**Status change**: %s → %s\n",
			markdownText(StatusLabel(it.FromStatus), 0), markdownText(StatusLabel(it.ToStatus), 0))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		fmt.Fprintf(b, "**Type**: %s\n", markdownText(it.VulnClass, 0))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		fmt.Fprintf(b, "**Asset**: %s\n", markdownText(a, 0))
	}
	if it.Summary != "" {
		if s := markdownText(it.Summary, maxSummaryRunes); s != "" {
			fmt.Fprintf(b, "**Overview**: %s\n", s)
		}
	}
	if it.DetailURL != "" {
		fmt.Fprintf(b, "[View details](%s)\n", it.DetailURL)
	}
}
