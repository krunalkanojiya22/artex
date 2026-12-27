package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Filter is the contract for the notification_channels.filter JSONB column: the filter conditions for a channel instance.
// All fields are optional; omitting one means "no filtering". This is exactly the fallback semantics for malformed config; see ParseFilter.
type Filter struct {
	// MinSeverity is the minimum severity threshold (low/medium/high/critical). Empty = no threshold.
	MinSeverity string `json:"min_severity"`
	// An empty TaskIDs / AssetIDs array means unrestricted; a non-empty one requires the event to intersect with it.
	TaskIDs  []int64 `json:"task_ids"`
	AssetIDs []int64 `json:"asset_ids"`
	// An empty VulnClassInclude means accept all; a non-empty one requires vulnclass to match any of its keywords.
	// VulnClassExclude excludes on any keyword match (exclusion takes precedence over inclusion).
	// Matching is case-insensitive substring matching, which is safer than regex: a user who gets a regex wrong will not silently disable the channel.
	VulnClassInclude []string `json:"vulnclass_include"`
	VulnClassExclude []string `json:"vulnclass_exclude"`
	// OnStatusChange decides whether the channel receives finding status-change events (meaningful only in realtime mode).
	OnStatusChange bool `json:"on_status_change"`
}

// ParseFilter parses the channel filter config.
//
// **Never returns an error.** This is a deliberate design choice: when filter config is malformed, it always degrades to the zero-value
// Filter (= no filtering = everything matches), because for a vulnerability notification system, **pushing one extra message is far better than
// silently missing one high-severity finding**. Turning a parse failure into "no push" would leave the user with a channel that looks configured
// but pushes nothing — the worst failure mode.
func ParseFilter(raw []byte) Filter {
	var f Filter
	if len(raw) == 0 {
		return f
	}
	// On parse failure, f keeps its zero value, i.e. no filtering.
	_ = json.Unmarshal(raw, &f)
	return f
}

// ValidMinSeverity reports whether s is a valid severity threshold (an empty string means no threshold).
func ValidMinSeverity(s string) bool {
	if s == "" {
		return true
	}
	_, ok := severityRank[s]
	return ok
}

// Validate checks the **restricted-value** fields in the filter config; called when a channel is saved.
//
// Why this must block at write time: Match judges an unknown threshold with `rank >= 0`, which is always true —
// that is, if min_severity has a typo ("hgih"), the filter silently stops working and becomes "push everything".
// This matches the package's trade-off of "better to over-push than to miss" (nothing is missed),
// but the consequence is that the user thinks they are doing tiered pushes while actually flooding the group with every finding,
// with no sign that they misconfigured it. This kind of "silent degradation" should be blocked at the entry point.
//
// Note that Validate is used only on the **write** path. The read path still uses ParseFilter's lenient semantics,
// so bad values already present in historical data do not make the whole channel unreadable.
func (f Filter) Validate() error {
	if !ValidMinSeverity(f.MinSeverity) {
		return fmt.Errorf("invalid minimum severity: %q. Choose from low / medium / high / critical, or leave it empty for no restriction", f.MinSeverity)
	}
	return nil
}

// Match decides whether an event should be delivered to a channel with this filter.
//
// **Never returns an error**, for the same reason as ParseFilter: any internal exception is handled as "match".
// Evaluation order: event type → severity threshold → task/asset scope → vulnerability-class keywords.
func Match(f Filter, s Snapshot) bool {
	// Status-change events are received only by channels that explicitly enable them. Off by default, because most users
	// expect "push" to mean "a new finding was discovered", not a running log that follows every status transition.
	if s.Kind == EventFindingStatusChanged && !f.OnStatusChange {
		return false
	}
	if !AtLeast(s.Severity, f.MinSeverity) {
		return false
	}
	if len(f.TaskIDs) > 0 && !slices.Contains(f.TaskIDs, s.TaskID) {
		return false
	}
	if len(f.AssetIDs) > 0 && !intersectsInt(f.AssetIDs, s.AssetIDs) {
		return false
	}
	// Exclusion takes precedence: any matching exclude keyword removes the event, even if it also matches the include list.
	if len(f.VulnClassExclude) > 0 && containsAnyFold(s.VulnClass, f.VulnClassExclude) {
		return false
	}
	if len(f.VulnClassInclude) > 0 && !containsAnyFold(s.VulnClass, f.VulnClassInclude) {
		return false
	}
	return true
}

func intersectsInt(a, b []int64) bool {
	// A linear scan is enough for small sets; both sides are on the order of "a few dozen picked by hand",
	// and building a map would cost more than it saves.
	for _, v := range b {
		if slices.Contains(a, v) {
			return true
		}
	}
	return false
}

// containsAnyFold reports whether s contains any keyword from keywords (case-insensitive).
func containsAnyFold(s string, keywords []string) bool {
	lower := strings.ToLower(s)
	for _, kw := range keywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
