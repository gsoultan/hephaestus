package hephaestus_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/detect"
	"github.com/gsoultan/hephaestus/detect/pattern"
	"github.com/gsoultan/hephaestus/policy"
)

type fakeJudge struct {
	sensitive bool
	err       error
	delay     time.Duration
	calls     int
	items     []hephaestus.JudgeItem
}

func (j *fakeJudge) Review(ctx context.Context, items []hephaestus.JudgeItem) ([]hephaestus.JudgeVerdict, error) {
	j.calls++
	j.items = append(j.items, items...)
	if j.delay > 0 {
		select {
		case <-time.After(j.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if j.err != nil {
		return nil, j.err
	}
	out := make([]hephaestus.JudgeVerdict, len(items))
	for i := range items {
		out[i] = hephaestus.JudgeVerdict{Item: i, Sensitive: j.sensitive, Confidence: 0.9, Reason: "fake"}
	}
	return out, nil
}

// judgeEngine has one detector that is always unsure (confidence 0.6).
func judgeEngine(t *testing.T, j hephaestus.Judge, opts ...hephaestus.Option) *hephaestus.Engine {
	t.Helper()
	d := pattern.MustNew(pattern.Spec{ID: "custom.project_code", Category: detect.CategoryCustom, Pattern: `\bPRJ-\d{4}\b`, Anchors: []string{"PRJ-"}, Base: 0.6})
	p := policy.Policy{Version: 1, Detectors: policy.Selection{Enable: []string{"custom.*"}},
		Rules: []policy.Rule{{ID: "block-projects", Action: policy.Block, When: policy.Condition{Detectors: []string{"custom.*"}}}}}
	opts = append([]hephaestus.Option{hephaestus.WithoutBuiltins(), hephaestus.WithDetectors(d), hephaestus.WithJudge(j, hephaestus.JudgeOptions{Timeout: 50 * time.Millisecond})}, opts...)
	e, err := hephaestus.Compile(p, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

var judgeInput = hephaestus.Input{Content: []byte("the roadmap for PRJ-2041 slipped again"), Channel: hephaestus.ChannelPrompt}

func TestJudgeConfirms(t *testing.T) {
	j := &fakeJudge{sensitive: true}
	res, err := judgeEngine(t, j).Scan(context.Background(), judgeInput)
	if err != nil || res.Verdict != hephaestus.Block || res.Findings[0].Confidence != 0.9 || res.Trace.JudgeCalls != 1 {
		t.Fatalf("verdict %s findings %+v trace %+v err %v", res.Verdict, res.Findings, res.Trace, err)
	}
	ev := res.Findings[0].Evidence
	if last := ev[len(ev)-1]; last.Layer != detect.LayerJudge || last.Signal != "sensitive: fake" {
		t.Errorf("evidence %+v", ev)
	}
	it := j.items[0]
	if string(it.Excerpt[it.Start:it.End]) != "PRJ-2041" || it.Channel != hephaestus.ChannelPrompt {
		t.Errorf("item %+v", it)
	}
}

func TestJudgeRejects(t *testing.T) {
	res, _ := judgeEngine(t, &fakeJudge{sensitive: false}).Scan(context.Background(), judgeInput)
	if res.Verdict != hephaestus.Allow || len(res.Findings) != 0 || res.Trace.CandidatesDropped != 1 {
		t.Fatalf("verdict %s findings %d trace %+v", res.Verdict, len(res.Findings), res.Trace)
	}
}

func TestJudgeFailureKeepsCascade(t *testing.T) {
	for name, j := range map[string]*fakeJudge{
		"error":   {err: errors.New("model unavailable")},
		"timeout": {sensitive: false, delay: time.Second},
	} {
		res, err := judgeEngine(t, j).Scan(context.Background(), judgeInput)
		if err != nil || res.Verdict != hephaestus.Block || res.Trace.JudgeErrors != 1 {
			t.Errorf("%s: verdict %s trace %+v err %v", name, res.Verdict, res.Trace, err)
		}
	}
}

func TestJudgeBudget(t *testing.T) {
	j := &fakeJudge{sensitive: true}
	e := judgeEngine(t, j, hephaestus.WithBudget(hephaestus.Budget{MaxJudgeCalls: -1}))
	res, _ := e.Scan(context.Background(), judgeInput)
	if j.calls != 0 || res.Trace.JudgeCalls != 0 {
		t.Errorf("judge called %d times with a budget of none", j.calls)
	}
	// Streaming: one call per scan by default, however many chunks.
	j = &fakeJudge{sensitive: true}
	big := strings.Repeat("filler text for a long log file. ", 1<<16) + " PRJ-2041 " + strings.Repeat("more filler. ", 1<<17) + " PRJ-7777"
	res, err := judgeEngine(t, j).ScanReader(context.Background(), strings.NewReader(big), hephaestus.Input{})
	if err != nil || j.calls != 1 || len(res.Findings) != 2 {
		t.Errorf("calls %d findings %d err %v", j.calls, len(res.Findings), err)
	}
}

func TestConfidentFindingsSkipJudge(t *testing.T) {
	j := &fakeJudge{}
	e, _ := hephaestus.Compile(policy.Default(), hephaestus.WithJudge(j, hephaestus.JudgeOptions{}))
	e.Scan(context.Background(), hephaestus.Input{Content: []byte("SSN 536-22-1874")})
	if j.calls != 0 {
		t.Errorf("judge called for a 0.95 finding")
	}
}
