package db

import "testing"

func TestForgetOpenCache(t *testing.T) {
	const dsn = "postgres://artex:test@127.0.0.1:5432/artextest_cache_unit?sslmode=disable"
	openInitializedDSNs.Store(dsn, struct{}{})
	if _, ok := openInitializedDSNs.Load(dsn); !ok {
		t.Fatal("expected dsn to be cached")
	}
	ForgetOpenCache(dsn)
	if _, ok := openInitializedDSNs.Load(dsn); ok {
		t.Fatal("expected ForgetOpenCache to remove dsn from cache")
	}
}
