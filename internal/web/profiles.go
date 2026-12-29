package web

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// awsProfiles returns the named profiles configured on this machine, sorted and
// deduplicated.
//
// Only section headers are read. The value side of these files holds long-lived
// secret keys and session tokens, and this function is reachable from a browser,
// so nothing but the profile name is ever parsed out — there is no code path
// here that could leak a credential even if a handler were changed to return
// more.
func awsProfiles() ([]string, error) {
	seen := make(map[string]struct{}, 8)
	var out []string

	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" {
			return
		}
		if _, ok := seen[name]; ok {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}

	// The credentials file names profiles bare; the config file prefixes all but
	// "default" with "profile ".
	for _, src := range []struct {
		path        string
		stripPrefix bool
	}{
		{credentialsFilePath(), false},
		{configFilePath(), true},
	} {
		if src.path == "" {
			continue
		}
		names, err := readProfileSections(src.path, src.stripPrefix)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			add(n)
		}
	}

	slices.Sort(out)
	if out == nil {
		out = []string{}
	}
	return out, nil
}

// readProfileSections extracts "[name]" headers. A missing file is not an
// error: a solo user with only environment credentials has neither file, and
// the GUI must still offer them the default credential chain.
func readProfileSections(path string, stripPrefix bool) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("web: read %s: %w", path, err)
	}
	defer f.Close()

	var names []string
	scanner := bufio.NewScanner(f)
	// Section headers are short; a long line is a malformed file or a value,
	// and either way is not a header. The default 64 KiB token cap is ample.
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if len(line) < 2 || line[0] != '[' {
			continue
		}
		end := strings.IndexByte(line, ']')
		if end < 0 {
			continue
		}
		name := strings.TrimSpace(line[1:end])
		if stripPrefix {
			// "profile qa" -> "qa"; a bare "[default]" has no prefix. Sections
			// that are not profiles at all ("sso-session foo", "services bar")
			// are dropped: offering one as a profile would produce a scan that
			// cannot authenticate.
			if trimmed, ok := cutPrefixWord(name, "profile"); ok {
				name = trimmed
			} else if name != "default" {
				continue
			}
		}
		if name == "" {
			continue
		}
		names = append(names, name)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("web: read %s: %w", path, err)
	}
	return names, nil
}

// cutPrefixWord strips a leading word plus its separating whitespace, reporting
// whether the word was there. It exists so "profiler" is not mistaken for the
// "profile" keyword.
func cutPrefixWord(s, word string) (string, bool) {
	rest, ok := strings.CutPrefix(s, word)
	if !ok || rest == "" {
		return s, false
	}
	trimmed := strings.TrimLeft(rest, " \t")
	if trimmed == rest {
		return s, false // no separating whitespace: a different word
	}
	return trimmed, trimmed != ""
}

// credentialsFilePath and configFilePath honor the AWS SDK's environment
// overrides, so the GUI lists the same profiles the scan will actually be able
// to use.
func credentialsFilePath() string {
	if p := os.Getenv("AWS_SHARED_CREDENTIALS_FILE"); p != "" {
		return p
	}
	return awsHomeFile("credentials")
}

func configFilePath() string {
	if p := os.Getenv("AWS_CONFIG_FILE"); p != "" {
		return p
	}
	return awsHomeFile("config")
}

func awsHomeFile(name string) string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".aws", name)
}

// regions is the AWS commercial partition, embedded rather than fetched.
// Calling ec2:DescribeRegions to populate a dropdown would mean the GUI could
// not offer a region picker before credentials exist, and asking AWS what
// regions exist is a network call the user did not ask for. The GovCloud and
// China partitions are absent because they need separate credentials and a
// separate endpoint resolver, which v1.0 does not support.
var regions = []string{
	"af-south-1",
	"ap-east-1",
	"ap-northeast-1",
	"ap-northeast-2",
	"ap-northeast-3",
	"ap-south-1",
	"ap-south-2",
	"ap-southeast-1",
	"ap-southeast-2",
	"ap-southeast-3",
	"ap-southeast-4",
	"ca-central-1",
	"ca-west-1",
	"eu-central-1",
	"eu-central-2",
	"eu-north-1",
	"eu-south-1",
	"eu-south-2",
	"eu-west-1",
	"eu-west-2",
	"eu-west-3",
	"il-central-1",
	"me-central-1",
	"me-south-1",
	"sa-east-1",
	"us-east-1",
	"us-east-2",
	"us-west-1",
	"us-west-2",
}

// awsRegions returns the region list. The slice is cloned so a handler — or a
// future caller that sorts or filters it — cannot mutate the package's copy.
func awsRegions() []string { return slices.Clone(regions) }
