package smart

import (
	"fmt"
	"testing"
)

func BenchmarkSelect(b *testing.B) {
	for _, n := range []int{1, 8, 32, 64} {
		b.Run(fmt.Sprintf("nodes_%d", n), func(b *testing.B) {
			s := mustCompile(b, config(n))
			q := query()
			var out Answer
			b.ReportAllocs()
			for b.Loop() {
				s.Select(q, &out)
				q.Bucket++
			}
			if out.Status != AnswerOK {
				b.Fatal(out.Status)
			}
		})
	}
}

func BenchmarkCompile(b *testing.B) {
	for _, n := range []int{8, 64} {
		b.Run(fmt.Sprintf("nodes_%d", n), func(b *testing.B) {
			c := config(n)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if _, err := Compile(c); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkHealthMerge(b *testing.B) {
	c := collector(b)
	observe(b, c, observation(2, 1, 1000, Down))
	observe(b, c, observation(3, 1, 1000, Down))
	p := DefaultMergePolicy()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := c.Merge(1000, p); err != nil {
			b.Fatal(err)
		}
	}
}
