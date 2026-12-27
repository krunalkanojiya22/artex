package notify

// Snapshot is the contract for the notification_events.snapshot JSONB column. The writer is the
// finding-insert transaction in the db layer; the readers are the delivery engine and filter
// matching in the server layer. It is defined in this package because it is the payload of the
// "notification domain": db only serializes it and does not interpret the fields.
//
// Why vulnerability fields are stored redundantly instead of looked up at render time: findings
// can be renamed, re-leveled, or change status after the fact, but a push should reflect the
// conclusion as it stood **when the event happened**. A later lookup would mislead, e.g. report
// something as "low" that was high at the time. This also means fan-out and rendering do not
// need to JOIN the findings, tasks, and assets tables.
type Snapshot struct {
	// Event kind: finding_created / finding_status_changed
	Kind      string  `json:"kind"`
	FindingID int64   `json:"finding_id"`
	TaskID    int64   `json:"task_id"`
	VulnClass string  `json:"vulnclass"`
	Name      string  `json:"name"`
	Severity  string  `json:"severity"`
	Summary   string  `json:"summary"`
	AssetIDs  []int64 `json:"asset_ids"`
	// Set only when kind=finding_status_changed.
	FromStatus string `json:"from_status,omitempty"`
	ToStatus   string `json:"to_status,omitempty"`
}

// Item is one pending finding to push, rendered by each channel.
type Item struct {
	FindingID int64
	Name      string
	VulnClass string
	Severity  string
	Summary   string
	// Assets are the resolved asset display names (e.g. domains/IPs). Filled in by the server
	// layer: this package does not touch the database, so it cannot look up names.
	Assets []string
	// DetailURL is the link back to the finding's detail page. Empty means public_base_url is
	// not configured, and rendering omits it.
	DetailURL string
	// Only for status-change events; when both are non-empty, rendered as "pending → fixed".
	FromStatus string
	ToStatus   string
}

// IsStatusChange reports whether this item is a status-change event.
func (i Item) IsStatusChange() bool { return i.FromStatus != "" || i.ToStatus != "" }

// Title returns the item's display title: prefer the manually assigned name, fall back to the
// vulnerability class (vulnclass), and use a placeholder if both are empty, so an empty title is
// never output.
func (i Item) Title() string {
	if i.Name != "" {
		return i.Name
	}
	if i.VulnClass != "" {
		return i.VulnClass
	}
	return "(unnamed vulnerability)"
}

// Message is the full content of one channel send.
type Message struct {
	// A single push has length 1; a digest push contains a whole batch.
	// An empty slice is invalid, so callers must guarantee at least one item.
	Items []Item
	// When Batch=true, render as a digest message (new title, plus the time window and item count).
	Batch bool
	// WindowMinutes is the digest period in minutes, used only when Batch=true for the text
	// "last N minutes". It is passed in explicitly from config on purpose instead of computed with
	// time.Since at render time: rendering stays deterministic, which makes it testable.
	WindowMinutes int
	// HomeURL is the platform dashboard address (global public_base_url); empty omits the dashboard link.
	HomeURL string
}
