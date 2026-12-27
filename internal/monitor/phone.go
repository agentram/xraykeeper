package monitor

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
)

// The times of the buttons. Without a source they are guesses.
const (
	pollEvery = 15 * time.Second
	// After a press somebody has the phone in the hand. Below 3 seconds Telegram makes a request wait.
	pollQuick = 4 * time.Second
	quickFor  = 5 * time.Minute
	// pressKept is a little more than the 150 seconds that Telegram keeps a press.
	pressKept = 3 * time.Minute
	// questionFor is how long "Yes, restart" works, and how long names of people stay in the chat.
	questionFor = 2 * time.Minute
	// linkKept is long enough to forward a link.
	linkKept = 10 * time.Minute
	// deleteUntil is the limit of Telegram: a bot cannot delete an older message.
	deleteUntil = 48 * time.Hour
	// panelEvery is how often the service looks whether its message is still there.
	panelEvery = time.Hour
	// captionAtMost and textAtMost are limits of Telegram for a text below a picture and for a message.
	captionAtMost = 1024
	textAtMost    = 4096
	qrSize        = 512 // as in `user link --qr-file`
)

// orderWait is how long an answer of root can take. The unit has 4 minutes, see internal/deploy.
var orderWait = map[string]time.Duration{OrderRestartVPN: 5 * time.Minute, OrderRestartServer: 10 * time.Minute, OrderPeople: 30 * time.Second, OrderLink: 30 * time.Second}

// PhoneState is what the service remembers about the buttons. It has no names and no links.
type PhoneState struct {
	// Chat is the bot and the chat of the messages below; the numbers mean nothing in another chat.
	Chat string `json:"chat"`
	// Message is the one with the state and the buttons.
	Message int64 `json:"message,omitempty"`
	// Handled are presses and buttons that worked already.
	Handled []Handled `json:"handled,omitempty"`
	Waiting *Waiting  `json:"waiting,omitempty"`
	News    string    `json:"news,omitempty"`
	// Delete are messages with links.
	Delete []Outdated `json:"delete,omitempty"`
}

// Handled is a press, or a button that works once.
type Handled struct {
	ID    string    `json:"id"`
	Until time.Time `json:"until"`
}

// Waiting is the order that root works on.
type Waiting struct {
	Order
	// Boot is the start of the system in which it was ordered.
	Boot string `json:"boot,omitempty"`
}

// Outdated is a message that the service deletes.
type Outdated struct {
	Message int64     `json:"message"`
	At      time.Time `json:"at"`
}

// Phone takes orders from the buttons in the chat. It has no rights: root does the work, see Orderer.
type Phone struct {
	On      bool // without it only what is left in the chat is removed
	Links   bool
	Key     ButtonKey
	Orders  string // the folder for the orders
	Answers string // the folder with the answers of root
	Boot    func() string

	next, quickUntil time.Time
	view             *view // what the message shows instead of the state
	looked           time.Time
	shown            string
	shownAt          time.Time
	nextShow         time.Time
	nextDelete       time.Time
	order            *Order // written after the message says so
}

// view is a question or a page of people. It is only in memory.
type view struct {
	text  string
	rows  [][]key
	until time.Time
}

// pause returns how long nothing has to be done.
func (p *Phone) pause(state *State, now time.Time) time.Duration {
	if !p.On && state.Phone == nil {
		return Every
	}
	if !p.On { // the rest of the chat has to be cleaned; shorter than a round, because every round starts this again
		return pollEvery
	}
	if state.Phone != nil && state.Phone.Waiting != nil {
		return time.Second
	}
	return max(0, p.next.Sub(now))
}

// step does what is due. save returns false when the state was not written anywhere.
func (p *Phone) step(ctx context.Context, state *State, s *Sender, now time.Time, save func() bool) {
	if s.Telegram == nil {
		state.Phone = nil
		return
	}
	if chat := s.Telegram.bot() + "/" + s.ChatID; state.Phone == nil || state.Phone.Chat != chat {
		if !p.On {
			state.Phone = nil
			return
		}
		state.Phone, p.shown = &PhoneState{Chat: chat}, ""
	}
	d := state.Phone
	p.deleteDue(ctx, d, s, now, save)
	if !p.On {
		if p.leave(ctx, d, s, now); d.Message == 0 && len(d.Delete) == 0 {
			state.Phone = nil
			save()
		}
		return
	}
	d.Handled = slices.DeleteFunc(d.Handled, func(h Handled) bool { return now.After(h.Until) })
	p.look(ctx, d, s, now, save)
	if !now.Before(p.next) {
		p.poll(ctx, state, s, now, save)
	}
	p.show(ctx, state, s, now, save)
	if p.order != nil {
		p.order.At = now.UTC()
		if err := writeJSON(filepath.Join(p.Orders, p.order.ID+".json"), p.order, 0o600); err != nil {
			d.Waiting, d.News = nil, "The order could not be written. Nothing was done."
		}
		p.order = nil
	}
}

// poll asks for presses.
func (p *Phone) poll(ctx context.Context, state *State, s *Sender, now time.Time, save func() bool) {
	presses, date, err := s.Telegram.presses(ctx)
	s.answered(now, date)
	p.next = now.Add(pollEvery)
	if now.Before(p.quickUntil) {
		p.next = now.Add(pollQuick)
	}
	var refused *TelegramError
	if errors.As(err, &refused) && refused.Code != http.StatusConflict { // another server asked at the same moment
		p.next = now.Add(max(refused.RetryAfter, firstWait))
	}
	d := state.Phone
	for _, one := range presses {
		// Only the saved person, and only in the chat with the bot. In a private chat both have one number.
		if strconv.FormatInt(one.From.ID, 10) != s.ChatID || strconv.FormatInt(one.Message.Chat.ID, 10) != s.ChatID || one.Message.Chat.Type != "private" {
			continue
		}
		b, id, ours := p.Key.read(s.ChatID, one.Data)
		if !ours || d.handled(one.ID) {
			continue
		}
		d.Handled = append(d.Handled, Handled{ID: one.ID, Until: now.Add(pressKept).UTC()})
		p.quickUntil, p.next = now.Add(quickFor), now.Add(pollQuick)
		if one.Message.ID != 0 && one.Message.ID != d.Message {
			// The buttons of another message, for example the one of `monitor test`. It takes the place, so a
			// message that the person deleted only on the phone comes back this way.
			if d.Message != 0 {
				_ = s.Telegram.remove(ctx, s.ChatID, d.Message)
			}
			d.Message, p.shown = one.Message.ID, ""
		}
		note := p.pressed(d, s, b, id, now)
		if saved := save(); !saved && p.order != nil {
			p.order, d.Waiting, note = nil, nil, "This cannot be noted on the server, so nothing was done."
		}
		_ = s.Telegram.answer(ctx, one.ID, note) // it only ends the waiting sign
	}
}

func (d *PhoneState) handled(id string) bool {
	return slices.ContainsFunc(d.Handled, func(h Handled) bool { return h.ID == id })
}

// pressed does what a button says and returns a short text for the person who pressed it.
func (p *Phone) pressed(d *PhoneState, s *Sender, b button, id string, now time.Time) string {
	if b.end != 0 && now.Unix() > int64(b.end) {
		return "This button was only for a short time. Nothing was done."
	}
	if d.Waiting != nil && b.do != buttonStatus {
		return "The server still works on the last order."
	}
	if !p.Links && (b.do == buttonPeople || b.do == buttonPerson) {
		return "Links are off on this server."
	}
	question := func(yes byte, text string) {
		until := now.Add(questionFor)
		p.view = &view{text: s.Label + ": " + text, until: until, rows: [][]key{{
			{"Yes, restart", p.Key.data(s.ChatID, button{do: yes, arg: randomNumber(), end: seconds(until)})},
			{"No", p.Key.data(s.ChatID, button{do: buttonStatus})},
		}}}
	}
	order := func(o Order) {
		p.view, d.News = nil, ""
		d.Waiting = &Waiting{Order: o, Boot: p.Boot()}
		d.Waiting.At, p.order = now.UTC(), &o
	}
	switch b.do {
	case buttonStatus:
		p.view, p.looked, d.News = nil, now, ""
	case buttonAskVPN:
		question(buttonRestartVPN, "restart the VPN? All connections end for a few seconds, and the apps connect again.")
	case buttonAskServer:
		question(buttonRestartServer, "restart the whole server? The VPN is off until it is back. If it does not come back, only the panel of the provider helps.")
	case buttonRestartVPN, buttonRestartServer:
		if d.handled(id) {
			return "This was ordered already."
		}
		d.Handled = append(d.Handled, Handled{ID: id, Until: now.Add(pressKept).UTC()})
		do := OrderRestartVPN
		if b.do == buttonRestartServer {
			do = OrderRestartServer
		}
		order(Order{ID: id, Do: do})
	case buttonPeople:
		order(Order{ID: randomID(), Do: OrderPeople, Page: b.arg})
	case buttonPerson:
		order(Order{ID: randomID(), Do: OrderLink, Person: b.arg})
	}
	return ""
}

func seconds(t time.Time) uint32 { return uint32(t.Unix()) } // #nosec G115 -- until the year 2106.

func randomNumber() uint32 {
	var raw [4]byte
	_, _ = rand.Read(raw[:]) // it never fails, see its documentation
	return uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
}

func randomID() string {
	raw := make([]byte, buttonCode)
	_, _ = rand.Read(raw)
	return hex.EncodeToString(raw)
}

// orderNews explains why an order was not done.
var orderNews = map[string]string{
	OrderOff:      "This is turned off on the server.",
	OrderAgain:    "This was done already, so it was not done again.",
	OrderBusy:     "Another command changes the server right now, so nothing was done. Try again in a few minutes.",
	OrderPackages: "Updates are being installed, so the server was not restarted. Try again in a few minutes.",
	OrderStopped:  "The VPN was stopped by hand or is not on this server, so nothing was started.",
	OrderDocker:   "Docker does not run, so nothing was done.",
	OrderDisk:     "The server cannot note the order on its disk, so nothing was done.",
	OrderNobody:   "This person is not on the server any more, or has a new link. Open the list again.",
}

// look takes the answer of root.
func (p *Phone) look(ctx context.Context, d *PhoneState, s *Sender, now time.Time, save func() bool) {
	if d.Waiting == nil || p.order != nil {
		return
	}
	waiting := *d.Waiting
	age := now.Sub(waiting.At)
	answer, err := readAnswer(p.Answers, waiting.ID)
	switch {
	case err == nil:
		d.Waiting = nil
		p.take(ctx, d, s, waiting, *answer, now)
	case waiting.Do == OrderRestartServer && waiting.Boot != "" && p.Boot() != waiting.Boot:
		d.Waiting = nil
		d.News = fmt.Sprintf("The server was restarted at %s and was away for %s.", clock(waiting.At), away(age))
	case age > orderWait[waiting.Do] || age < -Every:
		d.Waiting = nil
		d.News = "There was no answer to the last order."
		if waiting.Do == OrderRestartServer {
			d.News = "The server did not restart."
		}
	default:
		return
	}
	save()
}

// away writes a time that is mostly below a minute or two.
func away(d time.Duration) string {
	if d < 2*time.Minute {
		return fmt.Sprintf("%d s", int(max(0, d).Round(time.Second)/time.Second))
	}
	return short(d)
}

func (p *Phone) take(ctx context.Context, d *PhoneState, s *Sender, waiting Waiting, answer Answer, now time.Time) {
	switch {
	case answer.Result == OrderTooMany:
		limit := orderLimits[waiting.Do]
		d.News = fmt.Sprintf("That is allowed %s in %s, so nothing was done.", times(limit.times), short(limit.within))
	case answer.Result != OrderDone:
		if d.News = orderNews[answer.Result]; d.News == "" {
			d.News = "That did not work."
			if waiting.Do == OrderRestartVPN {
				d.News = "The restart of the VPN did not work. Next: restart the server, or " + doctorCommandFor(s)
			}
		}
	case waiting.Do == OrderRestartVPN:
		d.News = "The VPN was restarted at " + clock(now) + "."
	case waiting.Do == OrderPeople:
		p.view = p.list(s, answer, now)
	case waiting.Do == OrderLink && answer.Link != nil:
		d.News = p.sendLink(ctx, d, s, *answer.Link, now)
	}
}

func doctorCommandFor(s *Sender) string {
	return strings.TrimPrefix(s.withNext("", Problem{Next: doctorCommand}), ". Next: ") + "."
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return strconv.Itoa(n) + " times"
}

// list shows a page of people.
func (p *Phone) list(s *Sender, answer Answer, now time.Time) *view {
	v := &view{text: s.Label + ": whose link?", until: now.Add(questionFor)}
	if len(answer.People) == 0 {
		v.text = s.Label + ": nobody is on this server."
	}
	if answer.Pages > 1 {
		v.text += fmt.Sprintf(" Page %d of %d.", answer.Page+1, answer.Pages)
	}
	end := seconds(v.until)
	for _, person := range answer.People {
		v.rows = append(v.rows, []key{{person.Name, p.Key.data(s.ChatID, button{do: buttonPerson, arg: person.Number, end: end})}})
	}
	var last []key
	if answer.Page > 0 {
		last = append(last, key{"◀", p.Key.data(s.ChatID, button{do: buttonPeople, arg: answer.Page - 1})})
	}
	last = append(last, key{"Close", p.Key.data(s.ChatID, button{do: buttonStatus})})
	if answer.Page+1 < answer.Pages {
		last = append(last, key{"▶", p.Key.data(s.ChatID, button{do: buttonPeople, arg: answer.Page + 1})})
	}
	v.rows = append(v.rows, last)
	return v
}

// sendLink sends the link with its QR code, and notes that the message has to go.
func (p *Phone) sendLink(ctx context.Context, d *PhoneState, s *Sender, link PersonLink, now time.Time) string {
	what := "the link of "
	if link.Subscription == SubscriptionSent {
		what = "the address of the subscription of "
	}
	text := s.Label + ": " + what + link.Name + "\n\n" + link.Link + "\n"
	if link.Off {
		text += "\nThe access of this person is off at the moment."
	}
	const command = "`xraykeeper user subscription issue --username <name> --format link`"
	switch link.Subscription {
	case SubscriptionUnknown:
		text += "\nThis person has a subscription, but the server does not know its address: see Desk, or run " + command + "."
	case SubscriptionMaybe:
		text += "\nIf this person has a subscription, its address is better: see Desk, or run " + command + "."
	}
	gone := now.Add(linkKept)
	text += "\nThis message is deleted at " + gone.UTC().Format("15:04 UTC") + "."
	sent := func(message int64, err error) bool {
		if err == nil && message != 0 {
			d.Delete = append(d.Delete, Outdated{Message: message, At: gone.UTC()})
		}
		return err == nil
	}
	png, err := qrcode.Encode(link.Link, qrcode.Medium, qrSize)
	if err == nil && utf16Length(text) <= captionAtMost {
		if sent(s.Telegram.sendPicture(ctx, s.ChatID, png, text, link.Link)) {
			return "The link was sent."
		}
		return "Telegram did not take the link. Try again."
	}
	if utf16Length(text) > textAtMost {
		return "This link is too long for Telegram. See Desk."
	}
	if !sent(s.Telegram.sendMarked(ctx, s.ChatID, text, link.Link)) {
		return "Telegram did not take the link. Try again."
	}
	if err != nil || !sent(s.Telegram.sendPicture(ctx, s.ChatID, png, "", "")) {
		return "The link was sent without a QR code."
	}
	return "The link was sent."
}

// deleteDue deletes the messages with links after their time.
func (p *Phone) deleteDue(ctx context.Context, d *PhoneState, s *Sender, now time.Time, save func() bool) {
	before := len(d.Delete)
	if now.Before(p.nextDelete) {
		return
	}
	d.Delete = slices.DeleteFunc(d.Delete, func(o Outdated) bool {
		if now.Before(o.At) && o.At.Sub(now) <= linkKept {
			return false
		}
		if s.Telegram.remove(ctx, s.ChatID, o.Message) == nil {
			return true
		}
		p.nextDelete = now.Add(firstWait)
		return now.Sub(o.At) > deleteUntil
	})
	if len(d.Delete) != before {
		save()
	}
}

// leave takes the buttons away.
func (p *Phone) leave(ctx context.Context, d *PhoneState, s *Sender, now time.Time) {
	if d.Message == 0 || now.Before(p.nextShow) {
		return
	}
	if _, err := s.Telegram.edit(ctx, s.ChatID, d.Message, s.Label+": the buttons are turned off.", nil); err != nil {
		p.nextShow = now.Add(firstWait)
		return
	}
	d.Message = 0
}

// Leave removes what the monitoring left in the chat, before it is taken off the server.
func Leave(ctx context.Context, state State, s Sender, now time.Time) {
	d := state.Phone
	if d == nil || s.Telegram == nil || d.Chat != s.Telegram.bot()+"/"+s.ChatID {
		return
	}
	for _, one := range d.Delete {
		_ = s.Telegram.remove(ctx, s.ChatID, one.Message)
	}
	(&Phone{}).leave(ctx, d, &s, now)
}

// text is the state of the server for the message.
func (p *Phone) text(state *State, s *Sender) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: ", s.Label)
	switch d := state.Phone; {
	case d.Waiting != nil && d.Waiting.Do == OrderRestartServer:
		b.WriteString("the server restarts now. This message changes when it is back.")
		return b.String()
	case d.Waiting != nil && d.Waiting.Do == OrderRestartVPN:
		b.WriteString("the VPN restarts now.")
		return b.String()
	case d.Waiting != nil:
		b.WriteString("one moment.")
		return b.String()
	}
	if len(state.Problems) == 0 {
		b.WriteString("no problems")
	} else {
		fmt.Fprintf(&b, "open problems: %d", len(state.Problems))
	}
	for _, problem := range state.Problems {
		line := fmt.Sprintf("\n- %s: %s", problem.Level, problem.Text)
		if b.Len()+len(line) > messageAtMost {
			break
		}
		b.WriteString(line)
	}
	if state.Phone.News != "" {
		b.WriteString("\n\n" + state.Phone.News)
	}
	if state.Messages != nil && !state.Messages.MutedUntil.IsZero() {
		b.WriteString("\n\nNo messages until " + clock(state.Messages.MutedUntil) + ".")
	}
	if !p.looked.IsZero() {
		b.WriteString("\n\nLooked at " + p.looked.UTC().Format("15:04:05 UTC") + ".")
	}
	return b.String()
}

// keys are the buttons below the state. They have no end: each of them only asks or shows something. While an
// order runs there are none.
func (p *Phone) keys(chat string) [][]key {
	one := func(text string, do byte) key { return key{text, p.Key.data(chat, button{do: do})} }
	rows := [][]key{{one("Status", buttonStatus)}, {one("Restart VPN", buttonAskVPN), one("Restart server", buttonAskServer)}}
	if p.Links {
		rows[0] = append(rows[0], one("Links", buttonPeople))
	}
	return rows
}

// show brings the message in the chat up to date. A new one is sent only when the old one is gone.
func (p *Phone) show(ctx context.Context, state *State, s *Sender, now time.Time, save func() bool) {
	d := state.Phone
	if p.view != nil && !now.Before(p.view.until) {
		p.view = nil
	}
	if !p.looked.IsZero() && now.Sub(p.looked) >= questionFor {
		p.looked = time.Time{}
	}
	text, rows := p.text(state, s), p.keys(s.ChatID)
	switch {
	case d.Waiting != nil:
		rows = nil
	case p.view != nil:
		text, rows = p.view.text, p.view.rows
	}
	raw, _ := json.Marshal(rows)
	content := text + string(raw)
	if now.Before(p.nextShow) || content == p.shown && now.Sub(p.shownAt) < panelEvery {
		return
	}
	failed := func(err error) {
		wait := firstWait
		var refused *TelegramError
		if errors.As(err, &refused) {
			wait = max(wait, refused.RetryAfter)
		}
		p.nextShow = now.Add(wait)
	}
	if d.Message != 0 {
		gone, err := s.Telegram.edit(ctx, s.ChatID, d.Message, text, rows)
		if err != nil {
			failed(err)
			return
		}
		if gone {
			d.Message = 0
		}
	}
	if d.Message == 0 {
		message, err := s.Telegram.sendKeys(ctx, s.ChatID, text, rows, true)
		if err != nil {
			failed(err)
			return
		}
		d.Message = message
		save()
	}
	p.shown, p.shownAt = content, now
}

// ReadPhone reads what the installation allows. Without the key there are no buttons.
func ReadPhone(config Config, keyPath string) (*Phone, error) {
	phone := &Phone{Links: config.Links, Orders: OrdersDir, Answers: AnswersDir, Boot: bootID}
	if !config.Remote {
		return phone, nil
	}
	if !PrivateChat(config.ChatID) {
		return phone, errors.New("buttons work only in the chat of one person")
	}
	key, err := ReadButtonKey(keyPath)
	if err != nil {
		return phone, err
	}
	phone.Key, phone.On = key, true
	return phone, nil
}

// bootID is another one after every start of the system.
func bootID() string {
	raw, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(raw))
}
