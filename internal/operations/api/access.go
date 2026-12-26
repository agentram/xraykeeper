package api

// AccessPreview says before a change who gets and who loses which server.
type AccessPreview struct {
	Gains  []AccessChange `json:"gains,omitempty"`
	Losses []AccessChange `json:"losses,omitempty"`
	// WithoutServer are people who have no server in use after the change.
	WithoutServer      []string `json:"withoutServer,omitempty"`
	WithoutServerTotal int      `json:"withoutServerTotal,omitempty"`
	// Notes are sentences that the operator has to read before the change.
	Notes []string `json:"notes,omitempty"`
}

// AccessChange lists up to 100 people; Total counts all of them.
type AccessChange struct {
	ServerID string   `json:"serverId"`
	Server   string   `json:"server"`
	InUse    bool     `json:"inUse"`
	People   []string `json:"people"`
	Total    int      `json:"total"`
}
