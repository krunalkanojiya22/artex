package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/Autumn-27/artex/db"
)

// containsHan returns true if the string contains any CJK Han character.
// Hangul, Latin letters, digits and symbols are not Han and do not trigger it.
func containsHan(s string) (rune, bool) {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return r, true
		}
	}
	return 0, false
}

func sampleFindingNode(t *testing.T) *db.Node {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"vulnclass": "SQL Injection",
		"name":      "SQL injection in login form",
		"severity":  "high",
		"summary":   "Error-based SQL injection confirmed in the login parameter.",
		"evidence":  map[string]string{"poc": "' OR '1'='1"},
	})
	if err != nil {
		t.Fatalf("payload serialization failed: %v", err)
	}
	return &db.Node{ID: 1, Kind: "finding", Payload: payload}
}

func sampleDBFinding() *db.DBFinding {
	return &db.DBFinding{
		ID:              123,
		VulnClass:       "SQL Injection",
		Name:            "SQL injection in login form",
		Severity:        "high",
		Summary:         "Error-based SQL injection confirmed in the login parameter.",
		Evidence:        "' OR '1'='1",
		Status:          "confirmed",
		Report:          "Detailed analysis body.",
		CreatedAt:       time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		EvidenceVersion: 2,
		TaskDescription: "Penetration test of demo target",
		TrafficBindings: []db.FindingTrafficBinding{
			{
				ID:   9,
				Role: "request",
				Note: "Injection payload sent here",
				Snapshot: db.TrafficEvidenceSnapshot{
					Method: "POST",
					URL:    "https://sandbox.local/login",
					Status: 200,
				},
			},
		},
	}
}

// TestReportMarkdownSkeleton checks that the skeleton of the exploration-graph report
// (report.Markdown) is in English and contains no Han characters.
func TestReportMarkdownSkeleton(t *testing.T) {
	out := Markdown(Input{
		Title:       "Demo task",
		Goal:        "Full sandbox sweep",
		GeneratedAt: time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC),
		AssetCounts: map[string]int{"host": 2, "url": 5},
		Findings:    []*db.Node{sampleFindingNode(t)},
	})
	if r, ok := containsHan(out); ok {
		t.Fatalf("report skeleton still contains Han character %q:\n%s", string(r), out)
	}
	for _, want := range []string{
		"# Penetration Test Report: Demo task",
		"- **Task goal**: Full sandbox sweep",
		"- **Generated at**:",
		"## Summary",
		"- Confirmed vulnerabilities: **1**",
		"## Vulnerabilities",
		"**PoC / Evidence:**",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report skeleton is missing %q", want)
		}
	}
}

// TestReportMarkdownEmpty checks that the notice shown when there are no findings is in English.
func TestReportMarkdownEmpty(t *testing.T) {
	out := Markdown(Input{Title: "Empty task", GeneratedAt: time.Now()})
	if r, ok := containsHan(out); ok {
		t.Fatalf("empty report contains Han character %q:\n%s", string(r), out)
	}
	if !strings.Contains(out, "_No vulnerabilities were confirmed in this run._") {
		t.Errorf("empty report notice is not in English:\n%s", out)
	}
}

// TestFindingsMarkdownSkeleton checks that the findings summary/detail Markdown export skeleton and
// severity labels are in English and contain no Han characters.
func TestFindingsMarkdownSkeleton(t *testing.T) {
	f := sampleDBFinding()
	out := FindingsMarkdown([]*db.DBFinding{f}, time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC))
	if r, ok := containsHan(out); ok {
		t.Fatalf("findings summary report contains Han character %q:\n%s", string(r), out)
	}
	for _, want := range []string{
		"# Vulnerability Summary Report",
		"- **Generated at**:",
		"- **Total vulnerabilities**: 1",
		"## Summary",
		"| Severity | Count |",
		"| Critical |", "| High |", "| Medium |", "| Low |", // severity labels (same as UI status.severity)
		"## Vulnerability Details",
		"- **Type**: SQL Injection",
		"- **Status**: confirmed",
		"- **Task**: Penetration test of demo target",
		"- **Discovered at**:",
		"**Evidence:**",
		"**Detailed report:**",
		"## Related Traffic Evidence",
		"Evidence version: 2, binding count: 1.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary report is missing %q", want)
		}
	}

	single := SingleFindingMarkdown(f, time.Date(2026, 10, 4, 2, 30, 0, 0, time.UTC))
	if r, ok := containsHan(single); ok {
		t.Fatalf("single-finding report contains Han character %q:\n%s", string(r), single)
	}
	for _, want := range []string{
		"- **Severity**: high",
		"## Overview",
		"## Evidence",
		"## Detailed Report",
		"[Request message](evidence/123/9/request.http)",
		"[Response message](evidence/123/9/response.http)",
	} {
		if !strings.Contains(single, want) {
			t.Errorf("single-finding report is missing %q", want)
		}
	}
}

// TestFindingsCSVHeader checks that the CSV export header is in English and contains no Han characters.
// (Only the header row after the BOM needs to be English. Data values are kept as they are.)
func TestFindingsCSVHeader(t *testing.T) {
	raw := FindingsCSV([]*db.DBFinding{sampleDBFinding()})
	out := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	header := strings.SplitN(out, "\n", 2)[0]
	if r, ok := containsHan(header); ok {
		t.Fatalf("CSV header contains Han character %q: %s", string(r), header)
	}
	for _, col := range []string{"ID", "Name", "Type", "Severity", "Status", "Task", "Discovered at", "Overview", "Traffic evidence count", "Traffic evidence IDs"} {
		if !strings.Contains(header, col) {
			t.Errorf("CSV header is missing column %q: %s", col, header)
		}
	}
}
