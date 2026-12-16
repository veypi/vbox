package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/veypi/vbox"
)

func canonicalCases() []Case {
	cases := []Case{
		{Group: "canonical", Name: "join_pattern", Noise: Stable, Fn: func(b *testing.B) {
			if got := vbox.JoinPattern("/bench/root", "item*/?"); got != "/bench/root/item*/?" {
				b.Fatalf("unexpected pattern %q", got)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				stringSink = vbox.JoinPattern("/bench/root", "item*/?")
			}
		}},
		{Group: "canonical", Name: "expand_vars_home", Noise: Stable, Fn: func(b *testing.B) {
			value, ok := vbox.ExpandVars("~/bench/v0")
			if !ok || value == "" {
				b.Fatalf("expand failed: %q ok=%v", value, ok)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				stringSink, allowSink = vbox.ExpandVars("~/bench/v0")
				if !allowSink {
					b.Fatal("expand failed")
				}
			}
		}},
		{Group: "canonical", Name: "dedup_clean_1000", Noise: Stable, Fn: func(b *testing.B) {
			input := make([]string, 1000)
			for i := range input {
				input[i] = fmt.Sprintf("/bench/item%04d", i/2)
			}
			if got := len(vbox.DedupClean(input)); got != 500 {
				b.Fatalf("dedup length=%d", got)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				stringsSink = vbox.DedupClean(input)
				if len(stringsSink) != 500 {
					b.Fatal("dedup changed result")
				}
			}
		}},
	}
	for _, depth := range []int{1, 8, 32} {
		cases = append(cases,
			Case{Group: "canonical", Name: "follow_depth_" + strconv.Itoa(depth), Noise: Noisy, BenchTime: "100ms", Fn: canonicalPathBenchmark(depth, "follow")},
			Case{Group: "canonical", Name: "nofollow_depth_" + strconv.Itoa(depth), Noise: Noisy, BenchTime: "100ms", Fn: canonicalPathBenchmark(depth, "nofollow")},
		)
	}
	cases = append(cases,
		Case{Group: "canonical", Name: "pattern_literal_depth_8", Noise: Noisy, BenchTime: "100ms", Fn: canonicalPathBenchmark(8, "pattern")},
		Case{Group: "canonical", Name: "dual_forms_depth_8", Noise: Noisy, BenchTime: "100ms", Fn: canonicalPathBenchmark(8, "dual")},
		Case{Group: "canonical", Name: "dual_list_depth_8", Noise: Noisy, BenchTime: "100ms", Fn: canonicalPathBenchmark(8, "dual-list")},
		Case{Group: "canonical", Name: "follow_symlink", Noise: Noisy, BenchTime: "100ms", Fn: canonicalPathBenchmark(1, "follow-symlink")},
		Case{Group: "canonical", Name: "nofollow_symlink", Noise: Noisy, BenchTime: "100ms", Fn: canonicalPathBenchmark(1, "nofollow-symlink")},
	)
	return cases
}

func canonicalPathBenchmark(depth int, operation string) func(*testing.B) {
	return func(b *testing.B) {
		path := b.TempDir()
		for i := 0; i < depth; i++ {
			path = filepath.Join(path, fmt.Sprintf("d%02d", i))
		}
		if err := os.MkdirAll(path, 0o755); err != nil {
			b.Fatal(err)
		}
		canonical := vbox.Canonical(path)
		if canonical == "" {
			b.Fatal("empty canonical path")
		}
		if operation == "follow-symlink" || operation == "nofollow-symlink" {
			link := filepath.Join(b.TempDir(), "link")
			if err := os.Symlink(path, link); err != nil {
				b.Skipf("symlink unavailable: %v", err)
			}
			if operation == "follow-symlink" {
				if got := vbox.Canonical(link); got != canonical {
					b.Fatalf("follow symlink=%q want=%q", got, canonical)
				}
			} else {
				got := vbox.CanonicalNoFollow(link)
				if got == canonical || vbox.Canonical(got) != canonical {
					b.Fatalf("nofollow symlink=%q target=%q", got, canonical)
				}
			}
			path = link
		}
		var check func() bool
		switch operation {
		case "follow", "follow-symlink":
			check = func() bool { return vbox.Canonical(path) == canonical }
		case "nofollow", "nofollow-symlink":
			want := vbox.CanonicalNoFollow(path)
			check = func() bool { return vbox.CanonicalNoFollow(path) == want }
		case "pattern":
			want := vbox.CanonicalPattern(path + "/**")
			check = func() bool { return vbox.CanonicalPattern(path+"/**") == want }
		case "dual":
			check = func() bool { return len(vbox.DualForms(path)) > 0 }
		case "dual-list":
			input := []string{path, filepath.Join(path, "child")}
			check = func() bool { return len(vbox.DualList(input)) >= 2 }
		default:
			panic("unknown canonical operation: " + operation)
		}
		if !check() {
			b.Fatal("canonical fixture check failed")
		}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			switch operation {
			case "follow", "follow-symlink":
				stringSink = vbox.Canonical(path)
			case "nofollow", "nofollow-symlink":
				stringSink = vbox.CanonicalNoFollow(path)
			case "pattern":
				stringSink = vbox.CanonicalPattern(path + "/**")
			case "dual":
				stringsSink = vbox.DualForms(path)
			case "dual-list":
				stringsSink = vbox.DualList([]string{path, filepath.Join(path, "child")})
			}
			if operation == "dual" || operation == "dual-list" {
				if len(stringsSink) == 0 {
					b.Fatal("empty dual forms")
				}
			} else if !strings.HasPrefix(stringSink, "/") {
				b.Fatalf("unexpected canonical path %q", stringSink)
			}
		}
	}
}
