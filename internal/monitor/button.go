package monitor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"regexp"
)

// What a button does. The numbers are inside buttons that are in chats already, so they stay.
const (
	buttonStatus byte = iota + 1
	buttonAskVPN
	buttonAskServer
	buttonRestartVPN
	buttonRestartServer
	buttonPeople
	buttonPerson // sends the link
	buttonServices
	buttonTraffic
	buttonAskService
	buttonRestartService
	buttonHelp
	buttonAttention // a page of the people who need it
	buttonCard
)

// The parts of the data of a button: the server, what it does, for what, until when, and the code. Telegram
// allows 64 bytes; this is 31 characters.
const (
	buttonServer = 4
	buttonSigned = buttonServer + 1 + 4 + 4
	buttonCode   = 10
)

// ButtonKey is a file that every server makes for itself: a number that tells it which buttons are its own, and
// the secret of their codes.
type ButtonKey [buttonServer + 32]byte

// button is what the data of a button says.
type button struct {
	do  byte
	arg uint32
	// end is in seconds since 1970; 0 means never.
	end uint32
}

// ReadButtonKey reads the key that the installation made.
func ReadButtonKey(path string) (ButtonKey, error) {
	var key ButtonKey
	file, err := os.Open(path) // #nosec G304 -- a fixed path.
	if err != nil {
		return key, err
	}
	defer file.Close()
	if _, err := io.ReadFull(file, key[:]); err != nil {
		return key, errors.New("the key of the buttons is damaged")
	}
	return key, nil
}

// code signs the data for one chat.
func (k ButtonKey) code(chat string, signed []byte) []byte {
	sum := hmac.New(sha256.New, k[buttonServer:])
	sum.Write(signed)
	sum.Write([]byte(chat))
	return sum.Sum(nil)[:buttonCode]
}

// data is what Telegram sends back when somebody presses the button.
func (k ButtonKey) data(chat string, b button) string {
	raw := make([]byte, 0, buttonSigned+buttonCode)
	raw = append(raw, k[:buttonServer]...)
	raw = append(raw, b.do)
	raw = binary.BigEndian.AppendUint32(raw, b.arg)
	raw = binary.BigEndian.AppendUint32(raw, b.end)
	return base64.RawURLEncoding.EncodeToString(append(raw, k.code(chat, raw)...))
}

// read returns the button when this server made it for the chat. id names exactly this button.
func (k ButtonKey) read(chat, data string) (b button, id string, ours bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(data)
	if err != nil || len(raw) != buttonSigned+buttonCode {
		return button{}, "", false
	}
	signed, code := raw[:buttonSigned], raw[buttonSigned:]
	if [buttonServer]byte(signed[:buttonServer]) != [buttonServer]byte(k[:buttonServer]) || !hmac.Equal(code, k.code(chat, signed)) {
		return button{}, "", false
	}
	rest := signed[buttonServer:]
	return button{do: rest[0], arg: binary.BigEndian.Uint32(rest[1:]), end: binary.BigEndian.Uint32(rest[5:])}, hex.EncodeToString(code), true
}

var privateChat = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)

// PrivateChat reports whether a chat is one person. Groups have negative numbers, channels can have names.
func PrivateChat(id string) bool { return privateChat.MatchString(id) }
