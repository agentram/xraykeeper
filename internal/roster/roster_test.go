package roster

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"xraykeeper/internal/errtext"
	"xraykeeper/internal/model"
)

func TestPeopleList(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       []string // username/expiry/notes
		fails      string
	}{
		{"names", "anna\n\n  boris \n", []string{"anna//", "boris//"}, ""},
		{"columns in any order", "\ufeffNotes,Username,expiry\n\"a, b\",anna,2030-01-02\n,boris,\n", []string{"anna/2030-01-02/a, b", "boris//"}, ""},
		{"semicolons", "username;expiry\r\nanna;2030-01-02\r\n", []string{"anna/2030-01-02/"}, ""},
		{"a short line", "username,expiry\nanna\n", []string{"anna//"}, ""},
		{"unknown column", "username,phone\nanna,1\n", nil, `column "phone"`},
		{"a column twice", "username,notes,notes\nanna,1,2\n", nil, `column "notes"`},
		{"values without columns", "anna,2030-01-02\n", nil, "line 1 has several values"},
		{"too many values", "username\nanna,x\n", nil, "line 2 has more values"},
		{"open quote", "username\n\"anna\n", nil, "line"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := Parse(tc.text)
			if tc.fails != "" {
				if err == nil || !strings.Contains(err.Error(), tc.fails) {
					t.Fatalf("got %v, want %q", err, tc.fails)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			// The operation keeps the list as text.
			again, err := Parse(Encode(rows))
			if err != nil {
				t.Fatal(err)
			}
			for _, list := range [][]Row{rows, again} {
				var got []string
				for _, r := range list {
					got = append(got, r.Name()+"/"+r.Values["expiry"]+"/"+r.Values["notes"])
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("got %q, want %q", got, tc.want)
				}
			}
		})
	}
}

func TestAListWrittenAnewKeepsItsLines(t *testing.T) {
	rows, err := Parse("username\n\nanna\n\nboris\n")
	if err != nil {
		t.Fatal(err)
	}
	again, err := Parse(Encode(append(rows, Rows([]string{"carl"})...)))
	if err != nil {
		t.Fatal(err)
	}
	var lines []int
	for _, row := range again {
		lines = append(lines, row.Line)
	}
	if !slices.Equal(lines, []int{3, 5, 0}) {
		t.Fatalf("lines %v", lines)
	}
}

func TestProblemsAreOneErrorWithDetails(t *testing.T) {
	found := &Problems{}
	if found.Err() != nil {
		t.Fatal("an error without a problem")
	}
	found.Add(Row{Line: 4}, errors.New("second"))
	found.Add(Row{Line: 2}, errors.New("first"))
	var listed interface{ Problems() []string }
	err := found.Err()
	if !errors.As(err, &listed) || !slices.Equal(listed.Problems(), []string{"line 2: first", "line 4: second"}) || errtext.Code(err) != "PEOPLE_INVALID" {
		t.Fatalf("%v", err)
	}
	for range MaxProblems {
		found.Add(Row{}, errors.New("more"))
	}
	if !errors.As(found.Err(), &listed) || len(listed.Problems()) != MaxProblems+1 {
		t.Fatalf("%v", found.Err())
	}
}

func TestStateFollowsAChangeOfServersAndPeople(t *testing.T) {
	before := State{
		Groups:  []model.Group{{Name: "family", Servers: []int64{1, 3}, People: []string{"anna"}}},
		Links:   []model.PoolLink{{Entry: 1, Backend: 2}},
		Servers: []model.Server{{ID: 1, Name: "entry", Enabled: true}, {ID: 2, Name: "back", Enabled: true}, {ID: 3, Name: "single", Enabled: true}},
	}
	after := before.Copy()
	if err := after.Join([]string{"Family"}, []string{"boris", "anna"}); err != nil {
		t.Fatal(err)
	}
	after.ServerOut(3)
	after.ServerGone(1)
	if got := after.Groups[0]; !slices.Equal(got.People, []string{"anna", "boris"}) || !slices.Equal(got.Servers, []int64{3}) {
		t.Fatalf("%+v", got)
	}
	if len(after.Links) != 0 || len(after.Servers) != 2 || after.Servers[1].Enabled {
		t.Fatalf("%+v", after)
	}
	if len(before.Groups[0].People) != 1 || len(before.Groups[0].Servers) != 2 || len(before.Links) != 1 || !before.Servers[2].Enabled {
		t.Fatalf("the original changed: %+v", before)
	}
	if _, err := before.Server("back"); errtext.Code(err) != "GROUP_SERVER_IS_BACKEND" {
		t.Fatalf("a backend has its own place in a group: %v", err)
	}
	if err := after.Join([]string{"nobody"}, nil); errtext.Code(err) != "GROUP_NOT_FOUND" {
		t.Fatalf("%v", err)
	}
}
