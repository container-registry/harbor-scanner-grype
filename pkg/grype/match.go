package grype

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// match is one finding of Grype: a vulnerability in a package.
type match struct {
	Vulnerability vulnerability
	// RelatedVulnerabilities often has the entry of the NVD for a finding from
	// the data of a distribution.
	RelatedVulnerabilities []vulnerability
	Artifact               struct{ Name, Version string }
}

type vulnerability struct {
	ID string
	// Namespace starts with the name of the database that the entry is from.
	Namespace   string
	DataSource  string
	Severity    string
	Description string
	URLs        []string
	CVSS        []cvss
	CWEs        []struct{ CWE string }
	Fix         struct {
		Versions []string
		State    string
	}
}

type cvss struct {
	Type    string
	Version string
	Vector  string
	Metrics struct{ BaseScore float32 }
}

// matchSBOM compares the packages with the vulnerability database and calls
// handle for each match. The matches count only if it returns no error.
func (w *workspace) matchSBOM(ctx context.Context, binary string, env []string, s sbom, handle func(match)) error {
	out, err := w.run(ctx, command{
		name:   "grype",
		binary: binary,
		args:   []string{"sbom:" + s.path, "-o", "json"},
		env:    env,
	})
	if err != nil {
		return failure(ctx, "grype", out, err, credentials{})
	}

	var (
		distro     struct{ Name, Version string }
		descriptor struct{ Name string }
		withoutID  bool
	)
	err = decodeFile(out.stdout, []string{"matches", "distro", "descriptor"}, func(d *json.Decoder, key string) error {
		switch key {
		case "matches":
			return decodeArray(d, func(m match) {
				withoutID = withoutID || m.Vulnerability.ID == ""
				handle(m)
			})
		case "distro":
			return d.Decode(&distro)
		case "descriptor":
			return d.Decode(&descriptor)
		}
		// This includes ignoredMatches, which can be larger than the matches.
		return skipValue(d)
	})
	if err == nil && (descriptor.Name != "grype" || withoutID) {
		err = errors.New("the document is not a report of Grype")
	}
	if err != nil {
		return incompleteReport("grype", err)
	}
	if s.osPackages == 0 {
		return nil
	}
	return checkDistro(distro.Name, distro.Version, out.stderr)
}

// checkDistro returns an error if Grype had no data for the packages of the
// operating system. Grype itself reports no matches then and ends with exit code
// 0. For a release without data, only its warning tells this from a clean image.
func checkDistro(name, version, stderr string) error {
	notRecognized := &ScanError{ErrorUnknownDistro, "operating system not recognized; no vulnerability data applies"}
	if name == "" {
		return notRecognized
	}
	file, err := os.Open(stderr)
	if err != nil {
		return incompleteReport("grype", err)
	}
	defer file.Close()
	lines := bufio.NewScanner(file)
	lines.Buffer(nil, 1<<20)
	for lines.Scan() {
		_, warning, ok := strings.Cut(lines.Text(), " WARN ")
		switch {
		case !ok:
		case strings.Contains(warning, "no vulnerability data for this distro"):
			return &ScanError{ErrorUnknownDistro, fmt.Sprintf("no vulnerability data for this operating system release: %.100q", name+" "+version)}
		case strings.Contains(warning, "distro detection failed"),
			strings.Contains(warning, "Unable to determine the OS distribution"):
			return notRecognized
		}
	}
	if err := lines.Err(); err != nil {
		return incompleteReport("grype", err)
	}
	return nil
}
