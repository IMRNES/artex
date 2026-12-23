package db

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseDSL_SQLStyleLikeAndQuotes(t *testing.T) {
	cases := []struct {
		name      string
		dsl       string
		wantWhere string
		wantArgs  []any
	}{
		{
			name:      "prod_like_with_wildcards",
			dsl:       `domain=uillinois.edu AND domain LIKE %auth%`,
			wantWhere: `(domain ILIKE $1) AND (domain ILIKE $2)`,
			wantArgs:  []any{"%uillinois.edu%", "%auth%"},
		},
		{
			name:      "prod_ilike_unquoted",
			dsl:       `url ILIKE auth/customer`,
			wantWhere: `url ILIKE $1`,
			wantArgs:  []any{"%auth/customer%"},
		},
		{
			name:      "prod_exact_and_ilike",
			dsl:       `domain==ovo.id AND url ILIKE %merchants%`,
			wantWhere: `(domain = $1) AND (url ILIKE $2)`,
			wantArgs:  []any{"ovo.id", "%merchants%"},
		},
		{
			name:      "prod_or_lowercase_like",
			dsl:       `domain=uniku.ac.id OR domain like %.uniku.ac.id`,
			wantWhere: `((domain ILIKE $1) OR (domain ILIKE $2))`,
			wantArgs:  []any{"%uniku.ac.id%", "%.uniku.ac.id%"},
		},
		{
			name:      "single_quoted_value",
			dsl:       `domain LIKE '%api%'`,
			wantWhere: `domain ILIKE $1`,
			wantArgs:  []any{"%api%"},
		},
		{
			name:      "not_ilike",
			dsl:       `url NOT ILIKE '%static%'`,
			wantWhere: `(url IS NULL OR url NOT ILIKE $1)`,
			wantArgs:  []any{"%static%"},
		},
		{
			name:      "spaced_equals",
			dsl:       `domain = example.com`,
			wantWhere: `domain ILIKE $1`,
			wantArgs:  []any{"%example.com%"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node, err := ParseDSL(tc.dsl)
			if err != nil {
				t.Fatalf("ParseDSL(%q) unexpected error: %v", tc.dsl, err)
			}
			where, args, err := buildDSLWhere(node)
			if err != nil {
				t.Fatalf("buildDSLWhere(%q) unexpected error: %v", tc.dsl, err)
			}
			if where != tc.wantWhere {
				t.Fatalf("where = %q, want %q", where, tc.wantWhere)
			}
			if !reflect.DeepEqual(args, tc.wantArgs) {
				t.Fatalf("args = %#v, want %#v", args, tc.wantArgs)
			}
		})
	}
}

func TestParseDSL_UnexpectedTokenIncludesValue(t *testing.T) {
	_, err := ParseDSL(`domain=example.com foo`)
	if err == nil {
		t.Fatal("expected syntax error")
	}
	if !strings.Contains(err.Error(), `"foo"`) {
		t.Fatalf("expected offending token in error, got: %v", err)
	}
}
