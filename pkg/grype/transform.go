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

const (
	// attributeAdvisory names the vendor attribute with the original id of a
	// finding that is reported under its CVE id.
	attributeAdvisory = "advisory_id"
	// attributeCVSS names the vendor attribute that the portal of Harbor shows
	// in its CVSS3 column. It maps the source of a score to a cvssAttribute. An
	// item without a score of version 3 does not have it.
	attributeCVSS = "CVSS"
)

// cvssAttribute has the names that Harbor reads.
type cvssAttribute struct {
	V3Vector string   `json:"V3Vector,omitempty"`
	V3Score  *float32 `json:"V3Score,omitempty"`
}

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
		l.addItem(newItem(m, cve.ID, entries))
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
	score, source := preferredCVSS(entries)
	item := harbor.VulnerabilityItem{
		ID:               id,
		Pkg:              m.Artifact.Name,
		Version:          m.Artifact.Version,
		Status:           m.Vulnerability.Fix.State,
		FixVersion:       strings.Join(m.Vulnerability.Fix.Versions, ", "),
		Severity:         harbor.SevUnknown,
		Links:            []string{},
		PreferredCVSS:    score,
		VendorAttributes: vendorAttributes(m.Vulnerability.ID, id, score, source),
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

// vendorAttributes returns nil if there is nothing to add to the item.
func vendorAttributes(advisoryID, id string, score *harbor.CVSSDetails, source string) map[string]any {
	attributes := map[string]any{}
	if advisoryID != id {
		attributes[attributeAdvisory] = advisoryID
	}
	if score != nil && score.ScoreV3 != nil && source != "" {
		attributes[attributeCVSS] = map[string]cvssAttribute{source: {V3Vector: score.VectorV3, V3Score: score.ScoreV3}}
	}
	if len(attributes) == 0 {
		return nil
	}
	return attributes
}

// preferredCVSS returns the first score of version 3, or else of version 2, and
// its source. Harbor has no field for version 4.
func preferredCVSS(entries []vulnerability) (details *harbor.CVSSDetails, source string) {
	if score, source := findCVSS(entries, "3."); score != nil {
		return &harbor.CVSSDetails{ScoreV3: &score.Metrics.BaseScore, VectorV3: score.Vector}, source
	}
	if score, source := findCVSS(entries, "2."); score != nil {
		return &harbor.CVSSDetails{ScoreV2: &score.Metrics.BaseScore, VectorV2: score.Vector}, source
	}
	return nil, ""
}

// findCVSS prefers the primary source within an entry. The returned source is
// the database of the entry, such as nvd or github.
func findCVSS(entries []vulnerability, version string) (score *cvss, source string) {
	for _, entry := range entries {
		var found *cvss
		for i, score := range entry.CVSS {
			if strings.HasPrefix(score.Version, version) && (found == nil || found.Type != "Primary" && score.Type == "Primary") {
				found = &entry.CVSS[i]
			}
		}
		if found != nil {
			// A namespace is for example nvd:cpe or github:language:go.
			source, _, _ := strings.Cut(entry.Namespace, ":")
			return found, source
		}
	}
	return nil, ""
}
