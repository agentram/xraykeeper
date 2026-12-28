package defaults

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// KnownProblem names a security problem that affects XrayKeeper servers and the first version
// without it. `xraykeeper update` and `xraykeeper doctor` warn about servers that run an older one.
// Xray with MPTCP is not listed: whether the port listens with it is read from the server.
// Raise an entry when an update fixes something that matters for how XrayKeeper uses the image.
type KnownProblem struct {
	Repo, FixedIn, Reason string
}

// KnownProblemsDate is the day when the list was last compared with the upstream releases. Set it at every
// update release, also when no entry changes.
const KnownProblemsDate = "2026-12-24"

// knownProblemsAge is a guess: releases come about once a month, so three months mean that this copy of the
// program was not updated for long. Look at it again after the first half year of releases.
const knownProblemsAge = 90 * 24 * time.Hour

// KnownProblemsOld reports whether the list is too old to say that a version is safe.
func KnownProblemsOld(now time.Time) bool {
	day, err := time.Parse(time.DateOnly, KnownProblemsDate)
	return err != nil || now.Sub(day) > knownProblemsAge
}

var KnownProblems = []KnownProblem{
	{"nginx", "1.30.9", "security fixes in the web server behind the public port"},
	{"prom/prometheus", "3.17.0", "security fixes in Prometheus"},
	{"prom/alertmanager", "0.34.2", "other sites could call the Alertmanager API from a browser"},
	{"grafana/grafana", "12.4.18", "security fixes in Grafana"},
}

// SecurityProblem returns the known problem of an image reference, or an empty string.
func SecurityProblem(image string) string {
	repo, tag := SplitImage(image)
	for _, problem := range KnownProblems {
		if problem.Repo != repo {
			continue
		}
		if order, ok := CompareVersions(tag, problem.FixedIn); ok && order < 0 {
			return problem.Reason
		}
	}
	return ""
}

// SplitImage splits an image reference into the repository and the tag.
func SplitImage(image string) (repo, tag string) {
	image, _, _ = strings.Cut(strings.TrimSpace(image), "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		return image[:i], image[i+1:]
	}
	return image, ""
}

var versionRE = regexp.MustCompile(`^v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-.*)?$`)

// CompareVersions orders two x.y.z versions with an optional v prefix and suffix. The second
// result is false when either one has another form, such as latest.
func CompareVersions(a, b string) (int, bool) {
	left, right := versionRE.FindStringSubmatch(strings.TrimSpace(a)), versionRE.FindStringSubmatch(strings.TrimSpace(b))
	if left == nil || right == nil {
		return 0, false
	}
	for i := 1; i <= 3; i++ {
		x, errX := strconv.Atoi(left[i])
		y, errY := strconv.Atoi(right[i])
		if errX != nil || errY != nil {
			return 0, false
		}
		if x != y {
			if x < y {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}
