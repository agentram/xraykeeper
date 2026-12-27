package dto

// Group says which servers its people may use.
type Group struct {
	Name string `json:"name"`
	// Servers are the chosen servers and those that follow them in an HA pool.
	Servers []GroupServer `json:"servers"`
	People  []string      `json:"people,omitempty"`
	// PeopleTotal also counts people who are left out of People.
	PeopleTotal int `json:"peopleTotal"`
}

type GroupServer struct {
	ServerID string `json:"serverId"`
	Name     string `json:"name"`
	InUse    bool   `json:"inUse"`
	// Follows is set for a server that is here only because of its HA pool.
	Follows bool `json:"follows"`
}

type GroupPage struct {
	Items []Group `json:"items"`
}

// GroupPeoplePage lists the people of one group.
type GroupPeoplePage struct {
	Items      []string `json:"items"`
	NextCursor string   `json:"nextCursor,omitempty"`
}
