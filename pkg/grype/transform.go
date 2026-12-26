package grype

import (
	"slices"
	"strings"
	"time"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

// severities maps the names of Grype. SevNone is not in it, because Harbor uses
// that only for a whole artifact.
var severities = map[string]harbor.Severity{
	"Negligible": harbor.SevNegligible,
	"Low":        harbor.SevLow,
	"Medium":     harbor.SevMedium,
	"High":       harbor.SevHigh,
	"Critical":   harbor.SevCritical,
}

// itemKey is what Harbor uses to tell two vulnerabilities of a report apart.
type itemKey struct{ id, pkg, version string }

// vulnerabilityList collects the matches of one scan as items for Harbor.
type vulnerabilityList struct {
	items []harbor.VulnerabilityItem
	index map[itemKey]int
}

// attributeAdvisory names the vendor attribute with the original id of a finding
// that is reported under its CVE id.
const attributeAdvisory = "advisory_id"

// add adds the items of a match. Harbor allowlists work on CVE ids, so an
// advisory such as a GHSA or an ELSA is reported as the CVEs that it covers. The
// option --by-cve of Grype keeps only one of them.
func (l *vulnerabilityList) add(m match) {
	advisory := m.Vulnerability
	if isCVE(advisory.ID) {
		l.addItem(newItem(m, advisory.ID, append([]vulnerability{advisory}, m.RelatedVulnerabilities...)))
		return
	}
	var cves []vulnerability
	for _, related := range m.RelatedVulnerabilities {
		if isCVE(related.ID) && !slices.ContainsFunc(cves, func(v vulnerability) bool { return v.ID == related.ID }) {
			cves = append(cves, related)
		}
	}
	if len(cves) == 0 {
		l.addItem(newItem(m, advisory.ID, append([]vulnerability{advisory}, m.RelatedVulnerabilities...)))
		return
	}
	for _, cve := range cves {
		entries := []vulnerability{advisory, cve}
		if len(cves) > 1 {
			// The text and the score of the advisory are not about one CVE.
			entries = []vulnerability{cve, advisory}
		}
		item := newItem(m, cve.ID, entries)
		item.VendorAttributes = map[string]any{attributeAdvisory: advisory.ID}
		l.addItem(item)
	}
}

func isCVE(id string) bool { return strings.HasPrefix(id, "CVE-") }

// addItem keeps, of several items with the same key, one with a fix, and among
// equals the most severe one.
func (l *vulnerabilityList) addItem(item harbor.VulnerabilityItem) {
	key := itemKey{item.ID, item.Pkg, item.Version}
	i, ok := l.index[key]
	if !ok {
		if l.index == nil {
			l.index = map[itemKey]int{}
		}
		l.index[key] = len(l.items)
		l.items = append(l.items, item)
		return
	}
	known := l.items[i]
	hasFix, knownFix := item.FixVersion != "", known.FixVersion != ""
	if hasFix && !knownFix || hasFix == knownFix && item.Severity > known.Severity {
		l.items[i] = item
	}
}

// report returns the vulnerability report. Harbor and the API of the adapter
// take a report without a generation time as missing.
func (l *vulnerabilityList) report(artifact harbor.Artifact, scanner harbor.Scanner, generatedAt time.Time) harbor.ScanReport {
	severity := harbor.SevNone
	for _, item := range l.items {
		severity = max(severity, item.Severity)
	}
	return harbor.ScanReport{
		GeneratedAt:     generatedAt,
		Artifact:        artifact,
		Scanner:         scanner,
		Severity:        severity,
		Vulnerabilities: l.items,
	}
}

// newItem takes the description, the score and the CWE ids from the first of the
// entries that has them. The data of a distribution often lacks what the related
// entry of the NVD has.
func newItem(m match, id string, entries []vulnerability) harbor.VulnerabilityItem {
	item := harbor.VulnerabilityItem{
		ID:            id,
		Pkg:           m.Artifact.Name,
		Version:       m.Artifact.Version,
		Status:        m.Vulnerability.Fix.State,
		FixVersion:    strings.Join(m.Vulnerability.Fix.Versions, ", "),
		Severity:      harbor.SevUnknown,
		Links:         []string{},
		PreferredCVSS: preferredCVSS(entries),
	}
	// The severity of the distribution counts, also if the NVD has a higher one.
	if severity, ok := severities[m.Vulnerability.Severity]; ok {
		item.Severity = severity
	}
	for _, link := range append([]string{m.Vulnerability.DataSource}, m.Vulnerability.URLs...) {
		if link != "" && !slices.Contains(item.Links, link) {
			item.Links = append(item.Links, link)
		}
	}
	for _, entry := range entries {
		if item.Description == "" {
			item.Description = entry.Description
		}
		if len(item.CweIDs) == 0 {
			item.CweIDs = cweIDs(entry)
		}
	}
	return item
}

func cweIDs(entry vulnerability) []string {
	var ids []string
	for _, cwe := range entry.CWEs {
		if cwe.CWE != "" && !slices.Contains(ids, cwe.CWE) {
			ids = append(ids, cwe.CWE)
		}
	}
	return ids
}

// preferredCVSS returns the first score of version 3, or else of version 2.
// Harbor has no field for version 4.
func preferredCVSS(entries []vulnerability) *harbor.CVSSDetails {
	if score := findCVSS(entries, "3."); score != nil {
		return &harbor.CVSSDetails{ScoreV3: &score.Metrics.BaseScore, VectorV3: score.Vector}
	}
	if score := findCVSS(entries, "2."); score != nil {
		return &harbor.CVSSDetails{ScoreV2: &score.Metrics.BaseScore, VectorV2: score.Vector}
	}
	return nil
}

// findCVSS prefers the primary source within an entry.
func findCVSS(entries []vulnerability, version string) *cvss {
	for _, entry := range entries {
		var found *cvss
		for i, score := range entry.CVSS {
			if strings.HasPrefix(score.Version, version) && (found == nil || found.Type != "Primary" && score.Type == "Primary") {
				found = &entry.CVSS[i]
			}
		}
		if found != nil {
			return found
		}
	}
	return nil
}
