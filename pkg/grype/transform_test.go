package grype

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/container-registry/harbor-scanner-grype/pkg/harbor"
)

var (
	testScanner = harbor.Scanner{Name: "Grype", Vendor: "Anchore", Version: "0.124.0"}
	testTime    = time.Date(2026, 12, 26, 6, 0, 0, 0, time.UTC)
)

func transform(t *testing.T, matches ...string) harbor.ScanReport {
	t.Helper()
	var list vulnerabilityList
	for _, content := range matches {
		var m match
		require.NoError(t, json.Unmarshal([]byte(content), &m))
		list.add(m)
	}
	return list.report(testRequest("https://core", credentials{}).Artifact, testScanner, testTime)
}

func TestTransform_Debian(t *testing.T) {
	var list vulnerabilityList
	err := newTestWorkspace(t).matchSBOM(t.Context(), newFake(t, fakeRun{Stdout: "testdata/grype-debian.json"}), nil, sbom{osPackages: 1}, list.add)
	require.NoError(t, err)
	artifact := testRequest("https://core", credentials{}).Artifact
	score1, score2 := float32(4.3), float32(8.1)
	const tracker = "https://security-tracker.debian.org/tracker/"

	assert.Equal(t, harbor.ScanReport{
		GeneratedAt: testTime, Artifact: artifact, Scanner: testScanner, Severity: harbor.SevLow,
		Vulnerabilities: []harbor.VulnerabilityItem{
			{
				ID: "CVE-2011-3389", Pkg: "libgnutls30", Version: "3.6.7-4+deb10u12", Status: "not-fixed", Severity: harbor.SevNegligible,
				Description:   "The SSL protocol, as used in certain configurations in Microsoft Windows and Mic",
				Links:         []string{tracker + "CVE-2011-3389"},
				PreferredCVSS: &harbor.CVSSDetails{ScoreV2: &score1, VectorV2: "AV:N/AC:M/Au:N/C:P/I:N/A:N"},
				CweIDs:        []string{"CWE-326"},
			},
			{
				ID: "CVE-2019-17543", Pkg: "liblz4-1", Version: "1.8.3-1+deb10u1", Status: "wont-fix", Severity: harbor.SevLow,
				Description:   "LZ4 before 1.9.2 has a heap-based buffer overflow in LZ4_write32 (related to LZ4",
				Links:         []string{tracker + "CVE-2019-17543"},
				PreferredCVSS: &harbor.CVSSDetails{ScoreV3: &score2, VectorV3: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				CweIDs:        []string{"CWE-787"},
				VendorAttributes: map[string]any{"CVSS": map[string]cvssAttribute{
					"nvd": {V3Score: &score2, V3Vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"},
				}},
			},
			{
				ID: "CVE-2023-45918", Pkg: "libncursesw6", Version: "6.1+20181013-2+deb10u5", Status: "wont-fix", Severity: harbor.SevUnknown,
				Description: "ncurses 6.4-20230610 has a NULL pointer dereference in tgetstr in tinfo/lib_term",
				Links:       []string{tracker + "CVE-2023-45918"},
			},
		},
	}, list.report(artifact, testScanner, testTime))
}

func TestTransform_LanguagePackage(t *testing.T) {
	report := transform(t, `{"vulnerability": {"id": "GHSA-5j98-mcp5-4vw2", "severity": "High", "namespace": "github:language:javascript",
		"dataSource": "https://github.com/advisories/GHSA-5j98-mcp5-4vw2",
		"urls": ["https://example.com/1", "https://github.com/advisories/GHSA-5j98-mcp5-4vw2", ""],
		"cvss": [{"type": "Secondary", "version": "4.0", "vector": "v4", "metrics": {"baseScore": 9}},
			{"type": "Secondary", "version": "3.1", "vector": "second", "metrics": {"baseScore": 7.5}},
			{"type": "Primary", "version": "3.0", "vector": "first", "metrics": {"baseScore": 7.1}}],
		"cwes": [{"cwe": "CWE-78"}, {"cwe": "CWE-78"}, {"cwe": "CWE-79"}],
		"fix": {"versions": ["10.5.0", "11.1.0"], "state": "fixed"}},
		"relatedVulnerabilities": [{"id": "CVE-2025-64756", "description": "from the NVD", "cwes": [{"cwe": "CWE-1"}]}],
		"artifact": {"name": "glob", "version": "10.4.2", "type": "npm"}}`)
	score := float32(7.1)
	assert.Equal(t, []harbor.VulnerabilityItem{{
		ID: "CVE-2025-64756", Pkg: "glob", Version: "10.4.2", Status: "fixed", FixVersion: "10.5.0, 11.1.0",
		Severity: harbor.SevHigh, Description: "from the NVD",
		Links:         []string{"https://github.com/advisories/GHSA-5j98-mcp5-4vw2", "https://example.com/1"},
		PreferredCVSS: &harbor.CVSSDetails{ScoreV3: &score, VectorV3: "first"},
		CweIDs:        []string{"CWE-78", "CWE-79"},
		VendorAttributes: map[string]any{
			"advisory_id": "GHSA-5j98-mcp5-4vw2",
			"CVSS":        map[string]cvssAttribute{"github": {V3Score: &score, V3Vector: "first"}},
		},
	}}, report.Vulnerabilities)
	assert.Equal(t, harbor.SevHigh, report.Severity)
}

func TestTransform_AdvisoryWithoutCVE(t *testing.T) {
	report := transform(t, `{"vulnerability": {"id": "GHSA-1", "severity": "Low"}, "relatedVulnerabilities": [{"id": "GO-2024-1"}]}`)
	require.Len(t, report.Vulnerabilities, 1)
	assert.Equal(t, "GHSA-1", report.Vulnerabilities[0].ID)
	assert.Nil(t, report.Vulnerabilities[0].VendorAttributes)
}

// One advisory of Oracle or Amazon Linux can cover hundreds of CVEs.
func TestTransform_AdvisoryWithSeveralCVEs(t *testing.T) {
	report := transform(t, `{"vulnerability": {"id": "ELSA-2024-1607", "severity": "High", "description": "kernel update",
		"dataSource": "https://linux.oracle.com/errata/ELSA-2024-1607.html", "fix": {"versions": ["2"], "state": "fixed"}},
		"relatedVulnerabilities": [{"id": "CVE-1", "severity": "Low", "description": "one"}, {"id": "CVE-2"}, {"id": "CVE-1"}],
		"artifact": {"name": "kernel", "version": "1"}}`,
		// The same CVE from a second advisory stays one item.
		`{"vulnerability": {"id": "GHSA-1", "severity": "High"}, "relatedVulnerabilities": [{"id": "CVE-2"}], "artifact": {"name": "kernel", "version": "1"}}`)
	item := harbor.VulnerabilityItem{
		ID: "CVE-1", Pkg: "kernel", Version: "1", Status: "fixed", FixVersion: "2", Severity: harbor.SevHigh, Description: "one",
		Links:            []string{"https://linux.oracle.com/errata/ELSA-2024-1607.html"},
		VendorAttributes: map[string]any{"advisory_id": "ELSA-2024-1607"},
	}
	second := item
	second.ID, second.Description = "CVE-2", "kernel update"
	assert.Equal(t, []harbor.VulnerabilityItem{item, second}, report.Vulnerabilities)
}

// The portal of Harbor shows V3Score of each source in its CVSS3 column.
func TestTransform_CVSSAttribute(t *testing.T) {
	const score = `"cvss": [{"version": "3.1", "vector": "v3", "metrics": {"baseScore": 8.1}}, {"version": "2.0", "vector": "v2", "metrics": {"baseScore": 6.8}}]`
	testCases := []struct{ name, match, expected string }{
		{
			"advisory without a score",
			`{"vulnerability": {"id": "GHSA-1", "namespace": "github:language:go"}, "relatedVulnerabilities": [{"id": "CVE-1", "namespace": "nvd:cpe", ` + score + `}]}`,
			`{"advisory_id": "GHSA-1", "CVSS": {"nvd": {"V3Score": 8.1, "V3Vector": "v3"}}}`,
		},
		{
			"score of zero",
			`{"vulnerability": {"id": "CVE-1", "namespace": "nvd:cpe", "cvss": [{"version": "3.0", "vector": "v3"}]}}`,
			`{"CVSS": {"nvd": {"V3Score": 0, "V3Vector": "v3"}}}`,
		},
		{
			"only version 2",
			`{"vulnerability": {"id": "GHSA-1"}, "relatedVulnerabilities": [{"id": "CVE-1", "namespace": "nvd:cpe", "cvss": [{"version": "2.0", "vector": "v2", "metrics": {"baseScore": 6.8}}]}]}`,
			`{"advisory_id": "GHSA-1"}`,
		},
		{"no namespace", `{"vulnerability": {"id": "CVE-1", ` + score + `}}`, `null`},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			item := transform(t, tc.match).Vulnerabilities[0]
			require.NotNil(t, item.PreferredCVSS)
			attributes, err := json.Marshal(item.VendorAttributes)
			require.NoError(t, err)
			assert.JSONEq(t, tc.expected, string(attributes))
		})
	}
}

func TestTransform_OnlyCVSS4(t *testing.T) {
	report := transform(t, `{"vulnerability": {"id": "CVE-1", "cvss": [{"version": "4.0", "vector": "v4", "metrics": {"baseScore": 9}}]}}`)
	assert.Nil(t, report.Vulnerabilities[0].PreferredCVSS)
	assert.Nil(t, report.Vulnerabilities[0].VendorAttributes)
	// Harbor expects a list.
	assert.Equal(t, []string{}, report.Vulnerabilities[0].Links)
}

func TestTransform_Severities(t *testing.T) {
	for name, expected := range map[string]harbor.Severity{
		"Critical": harbor.SevCritical, "High": harbor.SevHigh, "Medium": harbor.SevMedium, "Low": harbor.SevLow,
		"Negligible": harbor.SevNegligible, "Unknown": harbor.SevUnknown, "": harbor.SevUnknown, "None": harbor.SevUnknown, "new": harbor.SevUnknown,
	} {
		report := transform(t, `{"vulnerability": {"id": "CVE-1", "severity": "`+name+`"}}`)
		assert.Equal(t, expected, report.Vulnerabilities[0].Severity, name)
		assert.Equal(t, expected, report.Severity, name)
	}
}

func TestTransform_Duplicates(t *testing.T) {
	const (
		low    = `{"vulnerability": {"id": "CVE-1", "severity": "Low", "fix": {"versions": ["2"]}}, "artifact": {"name": "a", "version": "1"}}`
		high   = `{"vulnerability": {"id": "CVE-1", "severity": "High"}, "artifact": {"name": "a", "version": "1"}}`
		medium = `{"vulnerability": {"id": "CVE-1", "severity": "Medium"}, "artifact": {"name": "a", "version": "1"}}`
		other  = `{"vulnerability": {"id": "CVE-1", "severity": "Medium"}, "artifact": {"name": "a", "version": "3"}}`
	)
	for _, matches := range [][]string{{low, other, high, low}, {high, other, low, medium}} {
		report := transform(t, matches...)
		require.Len(t, report.Vulnerabilities, 2)
		assert.Equal(t, "2", report.Vulnerabilities[0].FixVersion)
		assert.Equal(t, "3", report.Vulnerabilities[1].Version)
	}
	for _, matches := range [][]string{{high, medium}, {medium, high}} {
		report := transform(t, matches...)
		require.Len(t, report.Vulnerabilities, 1)
		assert.Equal(t, harbor.SevHigh, report.Severity)
	}
}

func TestTransform_Clean(t *testing.T) {
	report := transform(t)
	assert.Equal(t, harbor.SevNone, report.Severity)
	assert.Empty(t, report.Vulnerabilities)
	assert.Equal(t, testTime, report.GeneratedAt)
}
