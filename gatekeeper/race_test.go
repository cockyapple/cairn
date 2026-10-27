package gatekeeper_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/cockyapple/cairn/gatekeeper"
)

func declareOrder(t *testing.T, g *gatekeeper.Gatekeeper, from, to string) {
	t.Helper()
	if err := g.DeclareMessage(&gatekeeper.MessageType{
		Name: "order", From: []string{from}, To: []string{to},
		Validate: gatekeeper.Strict(gatekeeper.Field{Name: "intent", Enum: []string{"refund"}}, gatekeeper.Field{Name: "order", Pattern: `[0-9]+`}),
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTaintArrivingDuringReviewRefusesAGuardedAction(t *testing.T) {
	e := newEnv(t)
	g := gatekeeper.New(e.l)
	if err := g.AddAgent(&gatekeeper.Agent{Name: "actor", Key: e.actor, Allow: []string{"refund"}, Guard: []string{"refund"}, Review: []string{"refund"}}); err != nil {
		t.Fatal(err)
	}
	if err := g.AddAgent(&gatekeeper.Agent{Name: "reader", Key: e.reader, Allow: []string{"fetch", "bus.send:order"}, Untrusted: []string{"fetch"}}); err != nil {
		t.Fatal(err)
	}
	var runs int32
	g.Handle("refund", func(context.Context, []byte) ([]byte, error) { atomic.AddInt32(&runs, 1); return nil, nil })
	g.Handle("fetch", func(context.Context, []byte) ([]byte, error) { return []byte("x"), nil })
	declareOrder(t, g, "reader", "actor")
	ctx := context.Background()
	if _, err := g.Do(ctx, "reader", "fetch", []byte("u")); err != nil {
		t.Fatal(err)
	}
	if err := g.Send(ctx, "reader", "actor", "order", []byte(orderMsg)); err != nil {
		t.Fatal(err)
	}
	done := make(chan outcome, 1)
	go func() { r, err := g.Do(ctx, "actor", "refund", []byte("1")); done <- outcome{r, err} }()
	p := waitPending(t, g)
	mustTainted(t, g, "actor", false)
	if m := g.Receive("actor"); len(m) != 1 || !m[0].Tainted {
		t.Fatalf("%+v", m)
	}
	if err := g.Decide(gatekeeper.SignDecision(e.rev, p.Intent, true)); err != nil {
		t.Fatal(err)
	}
	if out := <-done; gatekeeper.ErrCode(out.err) != gatekeeper.CodeTaintedInput || atomic.LoadInt32(&runs) != 0 {
		t.Fatalf("%v runs=%d", out.err, atomic.LoadInt32(&runs))
	}
	if st := e.replays(t); len(st.OpenIntents) != 0 {
		t.Fatalf("%+v", st)
	}
}

func TestSenderCannotChangeAMessageWhileItWaitsForReview(t *testing.T) {
	e := newEnv(t)
	g := gatekeeper.New(e.l)
	if err := g.AddAgent(&gatekeeper.Agent{Name: "actor", Key: e.actor, Allow: []string{"bus.send:order"}, Review: []string{"bus.send:order"}, MaxArgs: 64}); err != nil {
		t.Fatal(err)
	}
	if err := g.AddAgent(&gatekeeper.Agent{Name: "reader", Key: e.reader, Allow: []string{"fetch"}}); err != nil {
		t.Fatal(err)
	}
	declareOrder(t, g, "actor", "reader")
	body := []byte(orderMsg)
	done := make(chan error, 1)
	go func() { done <- g.Send(context.Background(), "actor", "reader", "order", body) }()
	p := waitPending(t, g)
	copy(body, bytes.Repeat([]byte("X"), len(body)))
	if err := g.Decide(gatekeeper.SignDecision(e.rev, p.Intent, true)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	m := g.Receive("reader")
	if len(m) != 1 || string(m[0].Body) != orderMsg {
		t.Fatalf("the delivered message differs from the reviewed one: %+v", m)
	}
}

func TestHugeHandlerErrorStillCompletesTheIntent(t *testing.T) {
	e := newEnv(t)
	g := gatekeeper.New(e.l)
	if err := g.AddAgent(&gatekeeper.Agent{Name: "actor", Key: e.actor, Allow: []string{"boom"}}); err != nil {
		t.Fatal(err)
	}
	g.Handle("boom", func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New(strings.Repeat("é", 4<<20))
	})
	if _, err := g.Do(context.Background(), "actor", "boom", []byte("1")); err == nil {
		t.Fatal("the handler's error must reach the caller")
	}
	if st := e.replays(t); len(st.OpenIntents) != 0 {
		t.Fatalf("an oversized error text left the agent wedged behind an open intent: %+v", st)
	}
	if r := e.lastResult(t); !strings.HasPrefix(r, "error\n") || len(r) > 8<<10 || !utf8.ValidString(r) {
		t.Fatalf("logged result: %d bytes", len(r))
	}
}
