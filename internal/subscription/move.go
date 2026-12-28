package subscription

import (
	"crypto/subtle"
	"net/url"
	"slices"
	"strings"
	"time"
)

// noAddress is the token hash of a subscription whose address ended and that has no new one yet. No
// token is known that has it.
var noAddress = strings.Repeat("0", 64)

// HasAddress reports whether somebody can open the subscription.
func (b Bundle) HasAddress() bool { return b.TokenHash != noAddress }

// TokenFits reports whether the secret part of an address is the present one.
func (b Bundle) TokenFits(token string) bool {
	return validToken(token) && subtle.ConstantTimeCompare([]byte(tokenHash(token)), []byte(b.TokenHash)) == 1
}

// TokenOf returns the secret part of an address of this subscription, or an empty text.
func (b Bundle) TokenOf(address string) string {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil {
		return ""
	}
	_, path, _ := strings.Cut(u.Path, "/sub/")
	id, token, _ := strings.Cut(path, "/")
	if token, _, _ = strings.Cut(token, "/"); id != b.ID || !b.TokenFits(token) {
		return ""
	}
	return token
}

// Uses reports whether the client link has this ID.
func (e Entry) Uses(uuid string) bool {
	u, err := url.Parse(e.Link)
	return err == nil && u.User != nil && u.User.Username() == uuid
}

// BelongsTo reports whether the subscription in use gives access with this ID.
func (b Bundle) BelongsTo(owner, uuid string) bool {
	if b.Owner != owner || b.Disabled {
		return false
	}
	if b.ManagedKey != "" {
		return b.ManagedKey == tokenHash(uuid)
	}
	return slices.ContainsFunc(b.Entries, func(e Entry) bool { return e.Uses(uuid) })
}

// Move gives the subscriptions of a person another ID. Of a managed one only the owner changes here: its
// links follow when the servers have the ID. With newAddress the present address, the setup codes and the
// updates of phones end before anybody could read the new ID there. It reports whether something changed,
// and can run again after a stop.
func (s *Store) Move(owner, oldUUID, newUUID string, newAddress bool) (bool, error) {
	bundles, err := s.All()
	if err != nil {
		return false, err
	}
	moved := false
	for _, b := range bundles {
		if !b.BelongsTo(owner, oldUUID) {
			continue
		}
		if err := s.move(b.ID, owner, oldUUID, newUUID, newAddress); err != nil {
			return moved, err
		}
		moved = true
	}
	return moved, nil
}

func (s *Store) move(id, owner, oldUUID, newUUID string, newAddress bool) error {
	unlock, err := s.lock(id)
	if err != nil {
		return err
	}
	defer unlock()
	b, err := s.Read(id)
	if err != nil || !b.BelongsTo(owner, oldUUID) {
		return err
	}
	if b.ManagedKey == "" {
		if newAddress {
			return s.root.Remove(id + ".json")
		}
		for i, e := range b.Entries {
			if e.Uses(oldUUID) {
				u, err := url.Parse(e.Link)
				if err != nil {
					return err
				}
				u.User = url.User(newUUID)
				b.Entries[i].Link = u.String()
			}
		}
		return s.write(b)
	}
	b.ManagedKey = tokenHash(newUUID)
	if newAddress {
		b.TokenHash, b.Entries = noAddress, nil
	}
	return s.write(b)
}

// HasTokenHash reports whether the address of a subscription has this hash. An empty one means no address.
func (b Bundle) HasTokenHash(hash string) bool {
	if hash == "" {
		hash = noAddress
	}
	return b.TokenHash == hash
}

// TakeAddress gives a subscription the token hash that its address has on a delivery server. Without a
// hash the address ended there, and it ends here too. It reports whether something changed.
func (s *Store) TakeAddress(id, hash string) (bool, error) {
	if hash == "" {
		hash = noAddress
	}
	unlock, err := s.lock(id)
	if err != nil {
		return false, err
	}
	defer unlock()
	b, err := s.Read(id)
	if err != nil || b.Disabled || b.TokenHash == hash {
		return false, err
	}
	b.TokenHash = hash
	return true, s.write(b)
}

// Devices counts the phones that get their updates with a setup code of this subscription, and the codes
// that can still be used.
func (s *Invites) Devices(bundle Bundle, now time.Time) (phones, codes int, err error) {
	dir, err := s.root.Open(".")
	if err != nil {
		return 0, 0, err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return 0, 0, err
	}
	for _, name := range names {
		id, ok := strings.CutSuffix(name, ".invite")
		if !ok {
			continue
		}
		record, err := s.record(id)
		if err != nil || record.Bundle != bundle.ID || record.Generation != bundle.TokenHash {
			continue
		}
		switch _, err := s.read(id + ".claim"); {
		case err == nil:
			phones++
		case record.Version != 0 && now.Before(record.ExpiresAt):
			codes++
		}
	}
	return phones, codes, nil
}
