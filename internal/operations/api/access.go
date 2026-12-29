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
	// NoteDetails has the same notes in the same order for a program, which compares the code.
	NoteDetails []AccessNote `json:"noteDetails,omitempty"`
}

// Codes of the notes. A code keeps its meaning, while the text can change.
const (
	// NotePeopleCount has Total and Changed.
	NotePeopleCount = "PEOPLE_COUNT"
	// NoteWorkspaceRelease has the Release that every computer with this workspace needs after the change.
	NoteWorkspaceRelease = "WORKSPACE_RELEASE"
	// NoteAccessTurnedOn has the People who were disabled and get access by a new end date.
	NoteAccessTurnedOn = "ACCESS_TURNED_ON"
	// NoteServerWaits has the Servers that still wait for a change that is saved already and get it now.
	NoteServerWaits = "SERVER_WAITS"
	// NoteServerLogin says that the change decides who can log in to the server itself.
	NoteServerLogin = "SERVER_LOGIN"
	// NoteNewLinkWaits has the Servers that still lose an older ID of the person; the operation finishes
	// that and makes no other ID.
	NoteNewLinkWaits = "NEW_LINK_WAITS"
	// NoteAddressEnds and NoteAddressStays say what happens to the address of the subscription, with
	// Phones, Codes and AddressSaved.
	NoteAddressEnds  = "ADDRESS_ENDS"
	NoteAddressStays = "ADDRESS_STAYS"
	// NoteOpenConnections has the Servers where a connection that is open now can stay open.
	NoteOpenConnections = "OPEN_CONNECTIONS"
	// NoteLinksUpdate has the People whose subscription brings them the new keys, port or password of a server.
	NoteLinksUpdate = "LINKS_UPDATE"
	// NoteLinksEnd has the People without a subscription, who need a new link for that.
	NoteLinksEnd = "LINKS_END"
)

// AccessNote is one note. Only the fields that its code names are set.
type AccessNote struct {
	Code string `json:"code"`
	Text string `json:"text"`
	// Total counts the people of the list, and Changed those whose saved values change.
	Total   *int   `json:"total,omitempty"`
	Changed *int   `json:"changed,omitempty"`
	Release string `json:"release,omitempty"`
	// People has up to 100 names; PeopleTotal counts all of them.
	People      []string `json:"people,omitempty"`
	PeopleTotal int      `json:"peopleTotal,omitempty"`
	Servers     []string `json:"servers,omitempty"`
	// Phones counts the phones that were set up with a code, and Codes the unused setup codes.
	Phones *int `json:"phones,omitempty"`
	Codes  *int `json:"codes,omitempty"`
	// AddressSaved is set when the present address can be shown again.
	AddressSaved *bool `json:"addressSaved,omitempty"`
}

// AccessChange lists up to 100 people; Total counts all of them.
type AccessChange struct {
	ServerID string   `json:"serverId"`
	Server   string   `json:"server"`
	InUse    bool     `json:"inUse"`
	People   []string `json:"people"`
	Total    int      `json:"total"`
}
