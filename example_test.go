package hephaestus_test

import (
	"context"
	"fmt"

	"github.com/gsoultan/hephaestus"
	"github.com/gsoultan/hephaestus/policy"
)

func Example() {
	eng, err := hephaestus.Compile(policy.Default(), hephaestus.WithTokenKey([]byte("demo")))
	if err != nil {
		panic(err)
	}
	in := hephaestus.Input{
		Content: []byte("Refund card 4526 0181 5908 3012 for SSN 536-22-1874"),
		Channel: hephaestus.ChannelPrompt,
	}
	res, err := eng.Scan(context.Background(), in)
	if err != nil {
		panic(err)
	}
	out, _ := eng.Redact(in, res)
	fmt.Println(res.Verdict)
	fmt.Println(string(out))
	// Output:
	// redact
	// Refund card **** **** **** 3012 for SSN [REDACTED:gov_id.us_ssn]
}
