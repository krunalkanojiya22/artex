package notify

import (
	"strings"
	"unicode/utf8"
)

const ellipsis = "…"

// TruncateBytes truncates s to at most max bytes, guaranteeing the result is valid UTF-8 and no character is split.
//
// Why the cut must respect character boundaries: WeCom group-bot markdown has a hard limit of 4096 **bytes** (not
// characters), and a CJK character is 3 bytes. Slicing directly by bytes would split a character in two and produce invalid
// UTF-8 — the platform either rejects the whole message or shows garbage boxes. The approach here is to first step back from the budget position
// to the nearest rune start byte (utf8.RuneStart identifies continuation bytes 0b10xxxxxx).
//
// max<=0 means no limit. An ellipsis is appended after truncation, unless max is too small to fit one.
func TruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget := max - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		// max is shorter than the ellipsis: drop the ellipsis and truncate plainly, so the result does not end up exceeding max.
		budget = max
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// OneLine flattens multi-line text to a single line: it collapses all whitespace, then truncates by character count.
// Used for the title line of IM messages — summaries often contain newlines, and putting them straight into a table or title would break the layout.
// max<=0 means no length limit.
func OneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	return TruncateRunes(s, max)
}

// TruncateRunes truncates s to at most max characters (not bytes), appending an ellipsis when it is cut.
// max<=0 means no limit.
//
// The difference from TruncateBytes is the platform's counting rule: WeCom limits length in bytes, Telegram limits it in characters.
// Using the wrong rule does not raise an error; it just makes messages cut far shorter than expected (one CJK character = 3 bytes,
// so cutting at 4096 bytes leaves only about 1365 characters). That is why both functions must be kept and chosen per channel.
func TruncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + ellipsis
}

// TruncateHTML truncates an HTML fragment by character count, and guarantees no half-finished tag is produced.
//
// Cutting HTML by characters directly can leave a broken tag such as `<a href="htt`, and the platform parser either
// rejects the whole message with an error or swallows the following text as an attribute value. The approach here: first truncate by characters,
// then check whether the tail has an unclosed `<`; if so, step back to before it.
//
// No tag balancing (adding closing tags such as </b>): Telegram's HTML parser automatically closes unclosed tags,
// while implementing balancing ourselves would have to handle quotes in attributes, comments, and self-closing tags, a complexity out of proportion to the benefit.
func TruncateHTML(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	cut := TruncateRunes(s, max)
	// If the tail is a fragment starting with `<` (no `>` after the last `<`), step back to before the `<`.
	if lt := strings.LastIndex(cut, "<"); lt >= 0 && !strings.Contains(cut[lt:], ">") {
		cut = cut[:lt]
	}
	// If the tail is a cut-off HTML entity (such as `&amp;` cut into `&amp`), step back as well.
	// An entity fragment can cause the parser, which only accepts complete entities, to reject the **whole message**. A digest message over
	// the length limit is already common, so it is not worth dropping the whole notification over this.
	if amp := strings.LastIndex(cut, "&"); amp >= 0 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	return cut
}

// packItemCount computes how many entries can fit **completely** within the budget, for packing digest messages by whole entries.
//
// Why pack by whole entries instead of rendering the full text and then truncating: truncation makes the second half of the entries vanish without trace,
// while their delivery records would still be marked as delivered — invisible in the message and in the delivery history,
// and the findings would simply be gone. With whole-entry packing, entries that do not fit stay in the database for the next batch,
// and the kept the caller receives is exactly the number of entries this message actually delivered.
//
// Parameters: maxSize<=0 means no limit; reserve is the amount reserved for the message header/footer;
// size does the measuring (the platforms count differently: WeCom/DingTalk by bytes, Telegram by characters —
// using the wrong rule does not raise an error, it just squeezes CJK messages far below the limit);
// render turns entry idx into its actual text — the length varies with content and cannot be estimated.
//
// Always returns at least 1 (as long as there are entries). Even when a single entry is extremely long, it must still be sent, with the caller's
// final truncation as the fallback; otherwise one overlong finding would stall the whole batch permanently.
func packItemCount(items []Item, maxSize, reserve int, footer string, size func(string) int, render func(Item, int) string) int {
	if maxSize <= 0 {
		return len(items)
	}
	budget := maxSize - reserve - size(footer)
	if budget < 0 {
		budget = 0
	}
	used := 0
	for i, it := range items {
		used += size(render(it, i))
		if used > budget && i > 0 {
			return i
		}
	}
	return len(items)
}

// byteSize / runeSize are the two measuring rules for packItemCount. They are named so call sites do not
// use a bare func(s string) int closure, which would make it hard to tell at a glance which rule is in use.
func byteSize(s string) int { return len(s) }
func runeSize(s string) int { return utf8.RuneCountInString(s) }

// assetLine renders the asset list as one line of display text; beyond limit items the rest are omitted and the total is noted.
// A finding may be anchored to dozens of assets, and listing them all would flood the message.
func assetLine(assets []string, limit int) string {
	if len(assets) == 0 {
		return ""
	}
	if limit <= 0 || len(assets) <= limit {
		return strings.Join(assets, ", ")
	}
	return strings.Join(assets[:limit], ", ") + " etc. (" + itoa(len(assets)) + " total)"
}

// itoa is a short alias for strconv.Itoa, used only to build display text, to avoid importing strconv everywhere.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
