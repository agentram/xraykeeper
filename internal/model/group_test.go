package model

import "testing"

func TestAccessOfGroupsAndPools(t *testing.T) {
	// 1 is an HA entry with the backends 2 and 3; 3 also serves the entry 4. 5 and 6 stand alone.
	links := []PoolLink{{1, 2}, {1, 3}, {4, 3}}
	groups := []Group{
		{Name: "Office", Servers: []int64{1}, People: []string{"alice", "bob"}},
		{Name: "Home", Servers: []int64{5}, People: []string{"bob"}},
		{Name: "Empty", People: []string{"carol"}},
	}
	access := NewAccess(groups, links)
	for _, tc := range []struct {
		name    string
		servers []int64
	}{
		{"alice", []int64{1, 2, 3, 4}},
		{"bob", []int64{1, 2, 3, 4, 5}},
		{"carol", nil},
		{"dave", []int64{1, 2, 3, 4, 5, 6}},
	} {
		var got []int64
		for id := int64(1); id <= 6; id++ {
			if access.Allows(tc.name, id) {
				got = append(got, id)
			}
		}
		if len(got) != len(tc.servers) {
			t.Fatalf("%s may use %v, want %v", tc.name, got, tc.servers)
		}
		for i := range got {
			if got[i] != tc.servers[i] {
				t.Fatalf("%s may use %v, want %v", tc.name, got, tc.servers)
			}
		}
	}
	if none := NewAccess(nil, links); !none.Allows("alice", 6) {
		t.Fatal("without groups everybody may use every server")
	}
	if g := access.Group("office"); g == nil || g.Name != "Office" {
		t.Fatalf("group names ignore letter case, got %v", g)
	}
}

func TestCheckGroupName(t *testing.T) {
	for _, name := range []string{"Family", "Büro 2", "друзья"} {
		if err := CheckGroupName(name); err != nil {
			t.Errorf("%q: %v", name, err)
		}
	}
	for _, name := range []string{"", " a", "a,b", "a\nb", `a"b`, string(make([]byte, 65))} {
		if CheckGroupName(name) == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}
