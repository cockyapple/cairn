package logserver

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMkdirAllDurableCreatesTheWholeChain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a", "b", "c")
	if err := mkdirAllDurable(p); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(p); err != nil || !st.IsDir() {
		t.Fatalf("%v", err)
	}
	if err := mkdirAllDurable(p); err != nil {
		t.Fatalf("an existing directory is not an error: %v", err)
	}
}

func TestRootCacheNeverEvictsTheLargestSize(t *testing.T) {
	leaves := make([][]byte, maxCachedRoots*3)
	for i := range leaves {
		leaves[i] = []byte{byte(i)}
	}
	var c rootCache
	top := uint64(len(leaves))
	want := c.get(top, leaves)
	for n := uint64(1); n < top; n++ {
		c.get(n, leaves)
		if len(c.m) > maxCachedRoots || len(c.m) != len(c.order) {
			t.Fatalf("cache grew past its bound: %d entries, %d ordered", len(c.m), len(c.order))
		}
		if h, ok := c.m[top]; !ok || h != want {
			t.Fatalf("the whole-log root was evicted after size %d", n)
		}
	}
}
