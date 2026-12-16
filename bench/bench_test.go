package bench

import "testing"

func BenchmarkVbox(b *testing.B) {
	cases := Suite()
	groups := make([]string, 0)
	seen := make(map[string]bool)
	for _, c := range cases {
		if !seen[c.Group] {
			seen[c.Group] = true
			groups = append(groups, c.Group)
		}
	}
	for _, group := range groups {
		b.Run(group, func(b *testing.B) {
			for _, c := range cases {
				if c.Group == group {
					b.Run(c.Name, c.Fn)
				}
			}
		})
	}
}

func TestSuite(t *testing.T) {
	seen := make(map[string]bool)
	for _, c := range Suite() {
		if c.Group == "" || c.Name == "" || c.Fn == nil {
			t.Fatalf("incomplete case: %+v", c)
		}
		if c.Noise != Stable && c.Noise != Noisy {
			t.Fatalf("invalid noise for %s: %q", c.FullName(), c.Noise)
		}
		if c.ColdProcess && c.BenchTime != "1x" {
			t.Fatalf("cold-process case %s must use 1x", c.FullName())
		}
		if seen[c.FullName()] {
			t.Fatalf("duplicate case %s", c.FullName())
		}
		seen[c.FullName()] = true
	}
	if len(seen) == 0 {
		t.Fatal("empty benchmark suite")
	}
}

func TestFixtures(t *testing.T) {
	for _, size := range tableSizes {
		for _, position := range []string{"first", "middle", "last", "miss"} {
			fs := newFSMatchFixture(size, position)
			requireDecision(t, fs.rules.MatchPath(fs.target, fs.op), fs.want)
			net := newNetMatchFixture(size, position)
			allow, matched := net.rules.Resolve(net.target)
			requireNetDecision(t, allow, matched, net.wantMatched, net.wantAllow)
		}
	}
}
