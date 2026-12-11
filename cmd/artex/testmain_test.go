package main

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("cmd_artex")
	os.Exit(m.Run())
}
