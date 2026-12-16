// Package bench contains the public-API performance suite for vbox.
package bench

import (
	"strconv"
	"testing"
)

// Noise describes whether a case is suitable for same-host regression hints.
type Noise string

const (
	Stable Noise = "stable"
	Noisy  Noise = "noisy"
)

// Case is one selectable benchmark. BenchTime accepts Go's duration or Nx form.
type Case struct {
	Group       string
	Name        string
	Noise       Noise
	Requires    []string
	BenchTime   string
	ColdProcess bool
	Fn          func(*testing.B)
}

// FullName returns the stable report and runner-filter identity.
func (c Case) FullName() string { return c.Group + "/" + c.Name }

// Suite returns the deterministic case list. Fixtures are constructed by each
// benchmark invocation, while immutable raw inputs are shared by its iterations.
func Suite() []Case {
	var cases []Case
	for _, size := range tableSizes {
		for _, literal := range []bool{false, true} {
			name := "fs-glob"
			noise := Stable
			benchTime := ""
			if literal {
				name = "fs-literal"
				noise = Noisy
				benchTime = "200ms"
			}
			cases = append(cases, Case{
				Group:     "compile",
				Name:      name + "_rows_" + strconv.Itoa(size),
				Noise:     noise,
				BenchTime: benchTime,
				Fn:        compileFSBenchmark(rawFSRules(size, literal)),
			})
		}
		for _, position := range []string{"first", "middle", "last", "miss"} {
			cases = append(cases,
				Case{
					Group: "match-fs",
					Name:  "path_" + position + "_rows_" + strconv.Itoa(size),
					Noise: Stable,
					Fn:    matchFSBenchmark(newFSMatchFixture(size, position)),
				},
				Case{
					Group: "match-net",
					Name:  "resolve_" + position + "_rows_" + strconv.Itoa(size),
					Noise: Stable,
					Fn:    matchNetBenchmark(newNetMatchFixture(size, position)),
				},
			)
		}
	}
	cases = append(cases, parseCases()...)
	cases = append(cases, canonicalCases()...)
	cases = append(cases, matchExtraCases()...)
	cases = append(cases, preflightCases()...)
	cases = append(cases, launchCases()...)
	cases = append(cases, processCases()...)
	cases = append(cases, egressCases()...)
	return cases
}
