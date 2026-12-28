package monitor

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math/rand/v2"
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
	pollEvery = 5 * time.Second
	// After a press somebody has the phone in the hand.
	pollQuick = 3 * time.Second
	quickFor  = 5 * time.Minute
	// pollLongest is the longest wait when Telegram cannot be reached; a refused token waits up to longestWait.
	pollLongest = 5 * time.Minute
	// stepAtMost keeps a slow Telegram from holding up the round of a minute.
	stepAtMost = Every / 2
	// pressKept is much more than the 150 seconds that Telegram keeps a press, for a clock that jumps.
	pressKept = 24 * time.Hour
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

// orderWait is how long an answer of root can take. The unit has 5 minutes, see internal/deploy.
var orderWait = map[string]time.Duration{
	OrderRestartVPN: 6 * time.Minute, OrderRestartOne: 6 * time.Minute, OrderRestartServer: 10 * time.Minute,
	OrderPeople: 30 * time.Second, OrderLink: 30 * time.Second, OrderTraffic: 30 * time.Second,
}

// PhoneState is what the service remembers about the buttons. It has no names and no links.
type PhoneState struct {
	// Chat is the bot and the chat of the messages below; the numbers mean nothing in another chat.
	Chat string `json:"chat"`
	// Message is the one with the state and the buttons.
	Message int64 `json:"message,omitempty"`
	// Old are messages with buttons whose place another one took; they still have to go.
	Old []int64 `json:"old,omitempty"`
	// Move says that the message has to come again at the end of the chat, one of the Move constants.
	Move string `json:"move,omitempty"`
	// Handled are presses and buttons that worked already.
	Handled []Handled `json:"handled,omitempty"`
	Waiting *Waiting  `json:"waiting,omitempty"`
	News    string    `json:"news,omitempty"`
	// Delete are messages with links.
	Delete []Outdated `json:"delete,omitempty"`
	// Problem is why presses do not come, one of the Presses constants.
	Problem string `json:"problem,omitempty"`
}

// How the message with the buttons comes to the end of the chat, where the person looks.
const (
	MoveQuiet = "quiet" // something of this server stands below it
	MoveLoud  = "loud"  // the person waits for it
)

// Why presses do not come although Telegram answers.
const (
	PressesWebhook = "webhook" // another program gets them
)

// PressesText explains to a person why the buttons do not work.
func PressesText(problem string) string {
	if problem == PressesWebhook {
		return "Another program takes everything that the bot gets (a webhook), so the buttons do not work. Connect a new bot with `xraykeeper monitor token --all`."
	}
	return ""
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
	Now     func() time.Time
	After   func(time.Duration) <-chan time.Time // nil for the real one
	Facts   func() *Facts                        // what is known about this server, or nil

	next, quickUntil time.Time
	webhookUntil     time.Time // until then nobody asks for presses, because another program gets them
	// Until resume Telegram is not asked for anything. wait grows with every step that fails.
	resume     time.Time
	wait       time.Duration
	failed     bool  // in this step
	view       *view // what the message shows instead of the state
	page       pageOfPeople
	looked     time.Time
	shown      string
	shownAt    time.Time
	nextShow   time.Time
	nextDelete time.Time
	offset     int64 // the next request drops the updates before it
	pageLast   int64 // the end of a full page of presses, which goes after pageUntil
	pageUntil  time.Time
	commands   bool // the list of commands is set
	nextOld    time.Time
	order      *Order // written after the message says so
}

// pageOfPeople is the last list, as long as somebody looks at it. It is only in memory.
type pageOfPeople struct {
	Answer
	attention bool
}

// view is a question or another screen. It is only in memory.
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
	quiet := p.quiet(state).Sub(now)
	if !p.On { // the rest of the chat has to be cleaned; shorter than a round, because every round starts this again
		return max(quiet, pollEvery)
	}
	if state.Phone != nil && state.Phone.Waiting != nil {
		return max(quiet, time.Second)
	}
	return max(quiet, p.next.Sub(now), 0)
}

// quiet returns until when Telegram is left alone, also because it asked the messages to wait.
func (p *Phone) quiet(state *State) time.Time {
	if d := state.Messages; d != nil && d.Reason == SendTooMany && d.NextTry.After(p.resume) && d.waits(p.Now()) {
		return d.NextTry
	}
	return p.resume
}

// fail notes an error of Telegram. When it is about one request, only that one waits, and the answer is how long.
// Otherwise nothing is asked for a while: each request could take outsideAnswer, and the checks would wait for it.
func (p *Phone) fail(state *State, err error) time.Duration {
	var refused *TelegramError
	isRefused := errors.As(err, &refused)
	longest := longestWait
	switch {
	case !isRefused || refused.Code >= http.StatusInternalServerError:
		longest = pollLongest
	case refused.Code == http.StatusTooManyRequests:
	case refused.Code == http.StatusUnauthorized, refused.Code == http.StatusForbidden, refused.Code == http.StatusNotFound:
	default:
		return firstWait
	}
	p.failed = true
	p.wait = min(max(2*p.wait, firstWait), longest)
	wait := p.wait
	if isRefused && refused.RetryAfter > 0 {
		wait = max(wait, refused.RetryAfter)
	}
	p.resume = p.Now().Add(wait)
	if isRefused && refused.Code == http.StatusTooManyRequests && state.Messages != nil && state.Messages.NextTry.Before(p.resume) {
		state.Messages.NextTry = p.resume.UTC() // the messages come from the same bot
	}
	return wait
}

// webhook reports whether another program gets what the bot gets. The same code stands for another server that
// asked at the same moment, which is over at once.
func webhook(err error) bool {
	var refused *TelegramError
	return errors.As(err, &refused) && refused.Code == http.StatusConflict && strings.Contains(strings.ToLower(refused.Text), "webhook")
}

// step does what is due.
func (p *Phone) step(ctx context.Context, state *State, s *Sender, save func() kept) {
	if s.Telegram == nil {
		state.Phone = nil
		return
	}
	now := p.Now()
	if now.Before(p.quiet(state)) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, stepAtMost)
	defer cancel()
	p.failed = false
	if chat := s.Telegram.bot() + "/" + s.ChatID; state.Phone == nil || state.Phone.Chat != chat {
		if !p.On {
			state.Phone = nil
			return
		}
		state.Phone, p.shown = &PhoneState{Chat: chat}, ""
	}
	d := state.Phone
	p.deleteDue(ctx, state, s, now, save)
	defer func() { p.takeOld(ctx, state, s, now, save) }()
	if !p.On {
		if p.leave(ctx, state, s, now); d.Message == 0 && len(d.Delete) == 0 && len(d.Old) == 0 {
			state.Phone = nil
			save()
		}
		return
	}
	d.Handled = slices.DeleteFunc(d.Handled, func(h Handled) bool { return now.After(h.Until) })
	p.look(ctx, state, s, now, save)
	polled := !p.failed && !now.Before(p.next)
	if polled && now.Before(p.webhookUntil) {
		p.next = now.Add(pollEvery) // only to keep the message up to date
	} else if polled {
		p.poll(ctx, state, s, save)
	}
	if !p.failed {
		p.show(ctx, state, s, now, save)
	}
	if polled && !p.failed {
		p.wait = 0
	}
	if p.order != nil {
		p.order.At = p.Now().UTC() // the requests before took a while, and root refuses an old one
		if err := writeJSON(filepath.Join(p.Orders, p.order.ID+".json"), p.order, 0o600); err != nil {
			d.Waiting, d.News = nil, "The order could not be written. Nothing was done."
		}
		p.order = nil
	}
}

// poll asks for presses.
func (p *Phone) poll(ctx context.Context, state *State, s *Sender, save func() kept) {
	box, err := p.ask(ctx, state.Phone, s)
	now := p.Now()
	s.answered(now, box.date)
	p.next = now.Add(uneven(pollEvery))
	if now.Before(p.quickUntil) {
		p.next = now.Add(uneven(pollQuick))
	}
	d := state.Phone
	switch {
	case webhook(err):
		d.Problem, p.webhookUntil = PressesWebhook, now.Add(longestWait)
	case err == nil:
		d.Problem = ""
	}
	if err != nil {
		p.fail(state, err)
	}
	if err == nil && !p.commands {
		p.commands = s.Telegram.setCommands(ctx, s.ChatID) == nil // only a help, so nobody hears of an error
	}
	for _, got := range box.updates {
		if p.wrote(d, s, got, box.date) {
			// /start, /menu or anything else that the person writes brings the buttons to the end of the chat.
			d.Handled = append(d.Handled, Handled{ID: got.key(), Until: now.Add(pressKept).UTC()})
			d.Move, p.view, p.shown = MoveQuiet, nil, ""
			p.quickUntil, p.next, p.nextShow = now.Add(quickFor), now.Add(uneven(pollQuick)), time.Time{}
			save()
		}
		if got.Press == nil {
			continue
		}
		one := *got.Press
		// Only the saved person, and only in the chat with the bot. In a private chat both have one number.
		if strconv.FormatInt(one.From.ID, 10) != s.ChatID || strconv.FormatInt(one.Message.Chat.ID, 10) != s.ChatID || one.Message.Chat.Type != "private" {
			continue
		}
		b, id, ours := p.Key.read(s.ChatID, one.Data)
		if !ours || d.handled(one.ID) {
			continue
		}
		d.Handled = append(d.Handled, Handled{ID: one.ID, Until: now.Add(pressKept).UTC()})
		p.quickUntil, p.next = now.Add(quickFor), now.Add(uneven(pollQuick))
		if one.Message.ID != 0 && one.Message.ID != d.Message {
			// The buttons of another message, for example the one of `monitor test`. It takes the place, so a
			// message that the person deleted only on the phone comes back this way.
			d.replace(one.Message.ID)
			p.shown = ""
		}
		note := p.pressed(d, s, b, id, now)
		needed := keptInMemory
		if p.order != nil && p.order.Do == OrderRestartServer {
			needed = keptOnDisk // the press is still in the queue when the server is back
		}
		if save() < needed && p.order != nil {
			p.order, d.Waiting, note = nil, nil, "This cannot be noted on the server, so nothing was done."
		}
		if !p.failed {
			if err := s.Telegram.answer(ctx, one.ID, note); err != nil {
				p.fail(state, err) // the answer only ends the waiting sign, but the next request would wait too
			}
		}
	}
}

// ask gets what the bot got. A request within half a second after one of another server gets only the oldest update
// (measured on 28 December 2026). So while somebody has the phone in the hand, an answer with one that is known
// already is asked for again.
func (p *Phone) ask(ctx context.Context, d *PhoneState, s *Sender) (box inbox, err error) {
	for try := range 3 {
		if try > 0 {
			select {
			case <-ctx.Done():
				return box, ctx.Err()
			case <-p.after(uneven(time.Second)):
			}
		}
		if box, err = s.Telegram.inbox(ctx, p.offset); err != nil {
			return box, err
		}
		p.offset = p.drop(box)
		if len(box.updates) != 1 || !p.Now().Before(p.quickUntil) {
			break
		}
		one := box.updates[0]
		if p.wrote(d, s, one, box.date) {
			break
		}
		if one.Press != nil && !d.handled(one.Press.ID) {
			if _, _, ours := p.Key.read(s.ChatID, one.Press.Data); ours {
				break
			}
		}
	}
	return box, nil
}

// drop returns the offset for the next request. Every server drops for all of them, so a page of presses stays until
// the others had the time to see it.
func (p *Phone) drop(box inbox) int64 {
	if !box.full() {
		p.pageLast = 0
		return box.done()
	}
	if p.pageLast == 0 {
		p.pageLast, p.pageUntil = box.last(), p.Now().Add(2*pollEvery)
	} else if !p.Now().Before(p.pageUntil) {
		last := p.pageLast
		p.pageLast = 0
		return last + 1
	}
	return 0
}

func (p *Phone) after(d time.Duration) <-chan time.Time {
	if p.After != nil {
		return p.After(d)
	}
	return time.After(d)
}

// uneven keeps servers with one bot from asking at the same moment every time.
func uneven(d time.Duration) time.Duration {
	return d*3/4 + time.Duration(rand.Int64N(int64(d/2)))
}

func (u update) key() string { return "message " + strconv.FormatInt(u.ID, 10) }

// wrote reports whether the person of this chat wrote something just now.
func (p *Phone) wrote(d *PhoneState, s *Sender, one update, now time.Time) bool {
	m := one.Message
	return m != nil && m.Chat.Type == "private" && strconv.FormatInt(m.Chat.ID, 10) == s.ChatID &&
		now.Sub(time.Unix(m.Date, 0)) <= pressLives && !d.handled(one.key())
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
	if names := []byte{buttonPeople, buttonAttention, buttonCard, buttonPerson}; !p.Links && slices.Contains(names, b.do) {
		return "Links are off on this server."
	}
	question := func(yes byte, arg uint32, text string) {
		until := now.Add(questionFor)
		p.view = &view{text: s.Label + ": " + text, until: until, rows: [][]key{{
			{"Yes, restart", p.Key.data(s.ChatID, button{do: yes, arg: arg, end: seconds(until)})},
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
		question(buttonRestartVPN, randomNumber(), "restart the VPN? All connections end for a few seconds, and the apps connect again.")
	case buttonAskServer:
		question(buttonRestartServer, randomNumber(), "restart the whole server? The VPN is off until it is back. If it does not come back, only the panel of the provider helps.")
	case buttonAskService:
		if int(b.arg) >= len(orderServices) {
			return "This is not known here."
		}
		// The place, and a number that makes every question another one.
		question(buttonRestartService, b.arg|randomNumber()<<8, "restart "+orderServices[b.arg]+"? "+restartMeans[orderServices[b.arg]])
	case buttonRestartVPN, buttonRestartServer, buttonRestartService:
		if d.handled(id) {
			return "This was ordered already."
		}
		d.Handled = append(d.Handled, Handled{ID: id, Until: now.Add(pressKept).UTC()})
		switch b.do {
		case buttonRestartVPN:
			order(Order{ID: id, Do: OrderRestartVPN})
		case buttonRestartServer:
			order(Order{ID: id, Do: OrderRestartServer})
		default:
			order(Order{ID: id, Do: OrderRestartOne, Service: b.arg & 0xff})
		}
	case buttonServices:
		p.view = p.services(s, now)
	case buttonHelp:
		p.view = &view{text: s.Label + ": " + p.help(), until: now.Add(questionFor), rows: [][]key{{p.back(s)}}}
	case buttonTraffic:
		if p.Links {
			order(Order{ID: randomID(), Do: OrderTraffic})
		} else {
			p.view = p.traffic(s, Answer{}, now)
		}
	case buttonPeople, buttonAttention:
		order(Order{ID: randomID(), Do: OrderPeople, Page: b.arg, Attention: b.do == buttonAttention})
	case buttonCard:
		at := slices.IndexFunc(p.page.People, func(one Person) bool { return one.Number == b.arg })
		if at < 0 {
			return "Open the list again."
		}
		p.view = p.card(s, p.page.People[at], now)
	case buttonPerson:
		order(Order{ID: randomID(), Do: OrderLink, Person: b.arg})
	}
	return ""
}

func seconds(t time.Time) uint32 { return uint32(t.Unix()) } // #nosec G115 -- until the year 2106.

func randomNumber() uint32 {
	var raw [4]byte
	_, _ = cryptorand.Read(raw[:]) // it never fails, see its documentation
	return uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
}

func randomID() string {
	raw := make([]byte, buttonCode)
	_, _ = cryptorand.Read(raw)
	return hex.EncodeToString(raw)
}

// orderNews explains why an order was not done.
var orderNews = map[string]string{
	OrderOff:      "This is turned off on the server.",
	OrderAgain:    "This was done already, so it was not done again.",
	OrderBusy:     "Another command changes the server right now, so nothing was done. Try again in a few minutes.",
	OrderPackages: "Updates are being installed, so the server was not restarted. Try again in a few minutes.",
	OrderStopped:  "The VPN is stopped or not on this server, so nothing was started.",
	OrderDocker:   "Docker does not run, so nothing was done.",
	OrderDisk:     "The server cannot note the order on its disk, so nothing was done.",
	OrderNobody:   "This person is not on the server any more, or has a new link. Open the list again.",
	OrderPartly:   "Only a part of the VPN was restarted: Xray or HAProxy does not run on this server.",
	OrderNotUp:    "The VPN does not stay up, although nobody stopped it, so a restart does not help.",
	OrderDeploy:   "The server runs with other settings than the ones that this link would have.",
}

// look takes the answer of root.
func (p *Phone) look(ctx context.Context, state *State, s *Sender, now time.Time, save func() kept) {
	d := state.Phone
	if d.Waiting == nil || p.order != nil {
		return
	}
	waiting := *d.Waiting
	age := now.Sub(waiting.At)
	answer, err := readAnswer(p.Answers, waiting.ID)
	switch {
	case err == nil:
		d.Waiting = nil
		p.take(ctx, state, s, waiting, *answer, now, save)
	case waiting.Do == OrderRestartServer && waiting.Boot != "" && p.Boot() != waiting.Boot:
		d.Waiting = nil
		d.News, d.Move = fmt.Sprintf("The server was restarted at %s and was away for %s.", clock(waiting.At), away(age)), MoveLoud
	case age > orderWait[waiting.Do] || age < -Every:
		d.Waiting = nil
		d.News = "There was no answer to the last order."
		if waiting.Do == OrderRestartServer {
			d.News, d.Move = "The server did not restart.", MoveLoud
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

func (p *Phone) take(ctx context.Context, state *State, s *Sender, waiting Waiting, answer Answer, now time.Time, save func() kept) {
	d := state.Phone
	if waiting.Do == OrderRestartVPN || waiting.Do == OrderRestartOne || waiting.Do == OrderRestartServer {
		d.Move = MoveQuiet
	}
	switch {
	case answer.Result == OrderTooMany:
		limit := orderLimits[waiting.Do]
		d.News = fmt.Sprintf("That is allowed %s in %s, so nothing was done.", times(limit.times), short(limit.within))
	case waiting.Do == OrderRestartOne && answer.Result != OrderDone && serviceNews[answer.Result] != "":
		d.News = serviceOf(waiting) + serviceNews[answer.Result] + " Next: " + commandFor(s, doctorCommand)
	case answer.Result != OrderDone:
		if d.News = orderNews[answer.Result]; d.News == "" {
			d.News = "That did not work."
			if waiting.Do == OrderRestartVPN {
				d.News = "The restart of the VPN did not work. Next: restart the server, or " + commandFor(s, doctorCommand)
			}
		}
		switch answer.Result {
		case OrderPartly, OrderNotUp:
			d.News += " Next: " + commandFor(s, doctorCommand)
		case OrderDeploy:
			d.News += " Next: " + commandFor(s, "xraykeeper deploy <server>")
		}
	case waiting.Do == OrderRestartVPN:
		d.News = "The VPN was restarted at " + clock(now) + "."
	case waiting.Do == OrderRestartOne:
		d.News = serviceOf(waiting) + " was restarted at " + clock(now) + "."
	case waiting.Do == OrderPeople:
		p.page = pageOfPeople{answer, waiting.Attention}
		p.view = p.list(s, now)
	case waiting.Do == OrderTraffic:
		p.view = p.traffic(s, answer, now)
	case waiting.Do == OrderLink && answer.Link != nil:
		d.News = p.sendLink(ctx, state, s, *answer.Link, now, save)
	}
}

func commandFor(s *Sender, command string) string {
	return strings.TrimPrefix(s.withNext("", Problem{Next: command}), ". Next: ") + "."
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return strconv.Itoa(n) + " times"
}

// sendLink sends the link with its QR code. The message comes first without them, and its number is saved: an answer
// that gets lost on the way must not leave a link in the chat that nobody deletes.
func (p *Phone) sendLink(ctx context.Context, state *State, s *Sender, link PersonLink, now time.Time, save func() kept) string {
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
	d := state.Phone
	empty := s.Label + ": a link comes into this message."
	noted := func(message int64, err error) bool {
		if err != nil {
			p.fail(state, err)
			return false
		}
		d.Delete, d.Move = append(d.Delete, Outdated{Message: message, At: gone.UTC()}), MoveQuiet
		return save() == keptOnDisk // the memory is empty after a restart
	}
	picture := func(caption, part string) bool {
		code, err := qrcode.Encode(link.Link, qrcode.Medium, qrSize)
		if err != nil {
			return false
		}
		message, err := s.Telegram.sendPicture(ctx, s.ChatID, emptyPicture(), empty)
		if !noted(message, err) {
			return false
		}
		if err := s.Telegram.editPicture(ctx, s.ChatID, message, code, caption, part); err != nil {
			p.fail(state, err)
			return false
		}
		return true
	}
	const refused = "Telegram did not take the link. Try again."
	switch length := utf16Length(text); {
	case length <= captionAtMost:
		if !picture(text, link.Link) {
			return refused
		}
		return "The link was sent."
	case length > textAtMost:
		return "This link is too long for Telegram. See Desk."
	}
	message, err := s.Telegram.sendKeys(ctx, s.ChatID, empty, nil, false)
	if !noted(message, err) {
		return refused
	}
	if _, err := s.Telegram.editMarked(ctx, s.ChatID, message, text, link.Link, nil); err != nil {
		p.fail(state, err)
		return refused
	}
	if !picture("", "") {
		return "The link was sent without a QR code."
	}
	return "The link was sent."
}

// emptyPicture takes the place of a QR code until its message is noted.
func emptyPicture() []byte {
	var out bytes.Buffer
	_ = png.Encode(&out, image.NewPaletted(image.Rect(0, 0, qrSize, qrSize), color.Palette{color.White})) // into memory
	return out.Bytes()
}

// deleteDue deletes the messages with links after their time.
func (p *Phone) deleteDue(ctx context.Context, state *State, s *Sender, now time.Time, save func() kept) {
	d := state.Phone
	before := len(d.Delete)
	if now.Before(p.nextDelete) {
		return
	}
	d.Delete = slices.DeleteFunc(d.Delete, func(o Outdated) bool {
		if p.failed || now.Before(o.At) && o.At.Sub(now) <= linkKept {
			return false
		}
		err := s.removeLink(ctx, o.Message)
		if err == nil {
			return true
		}
		p.nextDelete = now.Add(p.fail(state, err))
		var refused *TelegramError
		return errors.As(err, &refused) && refused.Code == http.StatusBadRequest && now.Sub(o.At) > deleteUntil // without an answer the clock says nothing
	})
	if len(d.Delete) != before {
		save()
	}
}

// removeLink deletes a message with a link. When it is too old for that, the link is taken out of the text or the picture.
func (s *Sender) removeLink(ctx context.Context, message int64) error {
	stays, err := s.Telegram.removeOrKeep(ctx, s.ChatID, message)
	if !stays {
		return err
	}
	text := s.Label + ": the link was here."
	_, err = s.Telegram.edit(ctx, s.ChatID, message, text, nil)
	if refusedText(err) != "" {
		err = s.Telegram.editPicture(ctx, s.ChatID, message, emptyPicture(), text, "")
	}
	return err
}

// replace makes another message the one with the buttons.
func (d *PhoneState) replace(message int64) {
	d.Old = slices.DeleteFunc(d.Old, func(old int64) bool { return old == message })
	if d.Message != 0 {
		d.Old = append(d.Old, d.Message)
	}
	d.Message = message
}

// takeOld removes the messages whose place another one took. They can show names, so it goes on until they are gone.
func (p *Phone) takeOld(ctx context.Context, state *State, s *Sender, now time.Time, save func() kept) {
	d := state.Phone
	if d == nil || now.Before(p.nextOld) {
		return
	}
	before := len(d.Old)
	d.Old = slices.DeleteFunc(d.Old, func(message int64) bool {
		if p.failed {
			return false
		}
		err := p.takeAway(ctx, s, message)
		if err != nil {
			p.nextOld = now.Add(p.fail(state, err))
		}
		return err == nil || refusedText(err) != "" // it will not take it later either
	})
	if len(d.Old) != before {
		save()
	}
}

// leave takes the buttons away.
func (p *Phone) leave(ctx context.Context, state *State, s *Sender, now time.Time) {
	d := state.Phone
	if d.Message == 0 || p.failed || now.Before(p.nextShow) {
		return
	}
	if _, err := s.Telegram.edit(ctx, s.ChatID, d.Message, s.Label+": the buttons are turned off.", nil); err != nil {
		p.nextShow = now.Add(p.fail(state, err))
		return
	}
	d.Message = 0
}

// What `xraykeeper-monitor leave` prints: that it found a link, and that it left none.
const (
	LinkInChat = "link-in-chat"
	ChatClean  = "chat-clean"
)

// LinksLeft reports whether a message with a link is in the chat.
func (d *PhoneState) LinksLeft() bool { return d != nil && len(d.Delete) > 0 }

// Leave removes what the monitoring left in the chat, before it is taken off the server or gets another bot. It
// returns false when a message with a link stays.
func Leave(ctx context.Context, state State, s Sender) bool {
	d := state.Phone
	if d == nil || s.Telegram == nil || d.Chat != s.Telegram.bot()+"/"+s.ChatID {
		return !d.LinksLeft()
	}
	clean := true
	for _, one := range d.Delete {
		clean = s.removeLink(ctx, one.Message) == nil && clean
	}
	for _, message := range d.Old {
		clean = clean && (&Phone{}).takeAway(ctx, &s, message) == nil
	}
	if clean { // otherwise Telegram does not answer
		(&Phone{Now: time.Now}).leave(ctx, &state, &s, time.Now())
	}
	return clean
}

// text is the state of the server for the message.
func (p *Phone) text(state *State, s *Sender) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: ", s.Label)
	switch d := state.Phone; {
	case d.Waiting != nil && d.Waiting.Do == OrderRestartServer:
		b.WriteString("the server restarts now. A new message comes when it is back.")
		return b.String()
	case d.Waiting != nil && d.Waiting.Do == OrderRestartVPN:
		b.WriteString("the VPN restarts now.")
		return b.String()
	case d.Waiting != nil && d.Waiting.Do == OrderRestartOne:
		b.WriteString(serviceOf(*d.Waiting) + " restarts now.")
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
	if !p.looked.IsZero() {
		b.WriteString(p.numbers())
	}
	if state.Phone.News != "" {
		b.WriteString("\n\n" + state.Phone.News)
	}
	if why := PressesText(state.Phone.Problem); why != "" {
		b.WriteString("\n\n" + why)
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
	second := []key{one("Help", buttonHelp)}
	if p.Links {
		second = []key{one("People and links", buttonPeople), one("Help", buttonHelp)}
	}
	return [][]key{
		{one("Status", buttonStatus), one("Services", buttonServices), one("Traffic", buttonTraffic)}, second,
		{one("Restart VPN", buttonAskVPN), one("Restart server", buttonAskServer)},
	}
}

// show brings the message in the chat up to date. A new one is sent when the old one is gone or has to move.
func (p *Phone) show(ctx context.Context, state *State, s *Sender, now time.Time, save func() kept) {
	d := state.Phone
	if p.view != nil && !now.Before(p.view.until) {
		p.view = nil
	}
	if p.view == nil {
		p.page = pageOfPeople{}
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
	move := d.Move != "" && d.Waiting == nil && p.view == nil
	if now.Before(p.nextShow) || !move && content == p.shown && now.Sub(p.shownAt) < panelEvery {
		return
	}
	if d.Message != 0 && !move {
		gone, err := s.Telegram.edit(ctx, s.ChatID, d.Message, text, rows)
		if err != nil {
			p.nextShow = now.Add(p.fail(state, err))
			return
		}
		if gone {
			d.Message = 0
		}
	}
	if d.Message == 0 || move {
		// First the new one and then the old one goes, so the chat is never without buttons.
		message, err := s.Telegram.sendKeys(ctx, s.ChatID, text, rows, d.Move != MoveLoud)
		if err != nil {
			p.nextShow = now.Add(p.fail(state, err))
			return
		}
		d.replace(message)
		if move {
			d.Move = ""
		}
		save()
	}
	p.shown, p.shownAt = content, now
}

// takeAway removes a message with buttons. Telegram does not delete an old one, see deleteUntil; that one loses its buttons.
func (p *Phone) takeAway(ctx context.Context, s *Sender, message int64) error {
	stays, err := s.Telegram.removeOrKeep(ctx, s.ChatID, message)
	if stays {
		_, err = s.Telegram.edit(ctx, s.ChatID, message, s.Label+": the buttons are below.", nil)
	}
	return err
}

// ReadPhone reads what the installation allows. Without the key there are no buttons.
func ReadPhone(config Config, keyPath string) (*Phone, error) {
	phone := &Phone{Links: config.Links, Orders: OrdersDir, Answers: AnswersDir, Boot: bootID, Now: time.Now}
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
