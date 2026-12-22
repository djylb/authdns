package smart

import "testing"

func TestDefaultConfigRequiresCurrentRuntime(t *testing.T) {
	c, runtime := runtimeConfig(2)
	d := DefaultConfig(c.ValidUntil)
	d.Candidates, d.Generation, d.Seed = c.Candidates, c.Generation, c.Seed
	s := mustCompile(t, d)
	var result Answer
	s.Select(query(), &result)
	if result.Status != RuntimeUnavailable {
		t.Fatal("default policy accepted stale embedded runtime")
	}
	s.SelectWithRuntime(query(), runtime, &result)
	if result.Status != AnswerOK || result.Count != 2 || result.TTLSeconds != 60 {
		t.Fatalf("default answer = %+v", result)
	}
}
