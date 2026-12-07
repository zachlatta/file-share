package files

import (
	"strings"
	"testing"
)

func TestVerifyFor(t *testing.T) {
	const u = "https://files.example.com/ns/it's%20here.txt"
	quoted := `'https://files.example.com/ns/it'\''s%20here.txt'`
	cases := []struct {
		name       string
		restricted bool
		size       int64
		status     int
		want, not  []string
	}{
		{"small public", false, 10, 200, []string{"sha256sum", "shasum -a 256", "%{http_code} %{content_type}"}, []string{"-r "}},
		{"unknown size public", false, -1, 200, []string{"sha256sum"}, []string{"-r "}},
		{"large public", false, VerifyHashMaxBytes + 1, 206, []string{"-r 0-1023", "-o /dev/null", "%{http_code} %{content_type}"}, []string{"sha256"}},
		{"restricted", true, 10, 401, []string{"-o /dev/null", "%{http_code} %{content_type}"}, []string{"sha256", "-r "}},
	}
	for _, c := range cases {
		v := VerifyFor(u, c.restricted, c.size)
		if v.ExpectedStatus != c.status {
			t.Errorf("%s: expected_status %d, want %d", c.name, v.ExpectedStatus, c.status)
		}
		if !strings.HasPrefix(v.Command, "curl ") || !strings.Contains(v.Command, quoted) {
			t.Errorf("%s: command %q does not curl the quoted URL", c.name, v.Command)
		}
		for _, w := range c.want {
			if !strings.Contains(v.Command, w) {
				t.Errorf("%s: command %q lacks %q", c.name, v.Command, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(v.Command, n) {
				t.Errorf("%s: command %q has %q", c.name, v.Command, n)
			}
		}
	}
	// No URL yet (a grant without a name): the status is known, the command is not.
	if v := VerifyFor("", true, -1); v.ExpectedStatus != 401 || v.Command != "" {
		t.Fatalf("nameless grant: %+v", v)
	}
}
