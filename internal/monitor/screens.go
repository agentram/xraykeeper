package monitor

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// The screens behind the buttons of the chat. Every one goes back to the state by itself, see questionFor.

// restartMeans says what a restart of a service does to people.
var restartMeans = map[string]string{
	serviceXray:     "All connections end for a few seconds, and the apps connect again.",
	serviceHAProxy:  "All connections end for a few seconds, and the apps connect again.",
	serviceAgent:    "The VPN goes on. Limits and traffic are not counted for a few seconds.",
	serviceWeb:      "The VPN goes on. The web page is away for a few seconds.",
	serviceDelivery: "The VPN goes on. The apps cannot renew subscriptions for a few seconds.",
}

// serviceNews are answers that mean something else for one service than for the VPN.
var serviceNews = map[string]string{
	OrderStopped: " is stopped or not on this server, so nothing was started.",
	OrderNotUp:   " does not stay up, although nobody stopped it, so a restart does not help.",
	OrderFailed:  " could not be restarted.",
}

func serviceOf(w Waiting) string {
	if int(w.Service) >= len(orderServices) {
		return "The service"
	}
	return orderServices[w.Service]
}

func (p *Phone) back(s *Sender) key {
	return key{"Back", p.Key.data(s.ChatID, button{do: buttonStatus})}
}

func (p *Phone) facts() *Facts {
	if p.Facts == nil {
		return nil
	}
	return p.Facts()
}

// numbers is what "Status" adds to the problems.
func (p *Phone) numbers() string {
	facts := p.facts()
	if facts == nil {
		return ""
	}
	var b strings.Builder
	if all := len(facts.Containers); all > 0 {
		run := 0
		for _, c := range facts.Containers {
			if c.Problem == "" {
				run++
			}
		}
		fmt.Fprintf(&b, "\nServices: %d of %d run", run, all)
	}
	if n := facts.Numbers; n != nil {
		fmt.Fprintf(&b, "\nPeople: %d, with access %d, active now %d", n.All, n.Access, n.Active)
		var attention []string
		for _, one := range []struct {
			count int
			text  string
		}{{n.Blocked, "blocked by the limit"}, {n.Near, "near the limit"}, {n.Ending, "ending within 2 days"}} {
			if one.count > 0 {
				attention = append(attention, fmt.Sprintf("%d %s", one.count, one.text))
			}
		}
		if len(attention) > 0 {
			b.WriteString("\nLook at: " + strings.Join(attention, ", "))
		}
		b.WriteString("\nTraffic in all: " + size(n.Up+n.Down))
		if n.Torrents > 0 {
			who := fmt.Sprintf("%d people", n.TorrentPeople)
			if n.TorrentPeople == 1 {
				who = "1 person"
			}
			fmt.Fprintf(&b, "\nBitTorrent blocked in 7 days: %s of %s", connections(int64(n.Torrents)), who)
		}
	}
	if t := facts.Traffic; t != nil && t.AllowanceBytes > 0 {
		fmt.Fprintf(&b, "\nTraffic of the month: %s of %s (%.0f %%)", size(t.UsedBytes), size(t.AllowanceBytes), 100*t.UsedBytes/t.AllowanceBytes)
	}
	if b.Len() == 0 {
		return ""
	}
	return "\n" + b.String()
}

func connections(n int64) string {
	if n == 1 {
		return "1 connection"
	}
	return fmt.Sprintf("%d connections", n)
}

// size writes bytes for people, with 1024 bytes in a KB as in `user list`.
func size(bytes float64) string {
	unit := 0
	units := []string{"B", "KB", "MB", "GB", "TB"}
	for bytes >= 1024 && unit < len(units)-1 {
		bytes, unit = bytes/1024, unit+1
	}
	if unit == 0 || bytes >= 100 {
		return fmt.Sprintf("%.0f %s", bytes, units[unit])
	}
	return fmt.Sprintf("%.1f %s", bytes, units[unit])
}

// services shows what runs, with a button for each service that can be restarted.
func (p *Phone) services(s *Sender, now time.Time) *view {
	v := &view{until: now.Add(questionFor)}
	var b strings.Builder
	b.WriteString(s.Label + ": services")
	facts := p.facts()
	switch {
	case facts == nil:
		b.WriteString("\n\nNothing is known yet. Try again in a minute.")
	case !facts.DockerWorks:
		b.WriteString("\n\nDocker does not run or does not answer. Next: " + commandFor(s, doctorCommand))
	default:
		b.WriteString("\n")
		for _, c := range facts.Containers {
			if answers, asked := facts.Answers[c.Service]; c.Problem != "" {
				fmt.Fprintf(&b, "\n❌ %s %s", c.Service, c.Problem)
			} else if asked && !answers {
				fmt.Fprintf(&b, "\n❌ %s runs and does not answer", c.Service)
			} else {
				fmt.Fprintf(&b, "\n✅ %s runs for %s", c.Service, long(now.Sub(c.Started)))
			}
			if place := slices.Index(orderServices, c.Service); place >= 0 && c.Problem == "" {
				v.rows = append(v.rows, []key{{"Restart " + c.Service, p.Key.data(s.ChatID, button{do: buttonAskService, arg: uint32(place)})}}) // #nosec G115 -- a place in a short list.
			}
		}
		b.WriteString("\n\nSeen at " + facts.At.UTC().Format("15:04 UTC") + ".")
	}
	v.text, v.rows = b.String(), append(v.rows, []key{p.back(s)})
	return v
}

// long writes a time that can be weeks.
func long(d time.Duration) string {
	if d < 48*time.Hour {
		return short(max(0, d))
	}
	return fmt.Sprintf("%d days", int(d/(24*time.Hour)))
}

// traffic shows how much was used, and by whom when names may be in the chat.
func (p *Phone) traffic(s *Sender, answer Answer, now time.Time) *view {
	var b strings.Builder
	b.WriteString(s.Label + ": traffic")
	part := func(title string, use *Use) {
		if use == nil {
			return
		}
		fmt.Fprintf(&b, "\n\n%s: %s (↓ %s, ↑ %s)", title, size(float64(use.Up+use.Down)), size(float64(use.Down)), size(float64(use.Up)))
		for i, one := range use.Top {
			fmt.Fprintf(&b, "\n%d. %s %s", i+1, one.Name, size(float64(one.Used)))
		}
	}
	facts := p.facts()
	total := answer.Total
	if total == nil && facts != nil && facts.Numbers != nil {
		total = &Use{Up: int64(facts.Numbers.Up), Down: int64(facts.Numbers.Down)}
	}
	part("Today (UTC)", answer.Today)
	part("In all", total)
	if total == nil {
		b.WriteString("\n\nNothing is known. Next: " + commandFor(s, doctorCommand))
	}
	if facts != nil && facts.Traffic != nil && facts.Traffic.AllowanceBytes > 0 {
		t := facts.Traffic
		fmt.Fprintf(&b, "\n\nThis month: %s of the %s of the server", size(t.UsedBytes), size(t.AllowanceBytes))
	}
	return &view{text: b.String(), until: now.Add(questionFor), rows: [][]key{{p.back(s)}}}
}

// list shows a page of people.
func (p *Phone) list(s *Sender, now time.Time) *view {
	page := p.page
	v := &view{text: s.Label + ": people", until: now.Add(questionFor)}
	do := byte(buttonPeople)
	switch {
	case page.attention:
		do = buttonAttention
		v.text = s.Label + ": blocked, near the limit, or the access ends or ended"
		if len(page.People) == 0 {
			v.text = s.Label + ": nobody needs attention."
		}
	case len(page.People) == 0:
		v.text = s.Label + ": nobody is on this server."
	}
	if page.Pages > 1 {
		v.text += fmt.Sprintf(", page %d of %d", page.Page+1, page.Pages)
	}
	switch everybody := (button{do: buttonPeople}); {
	case page.attention:
		v.rows = append(v.rows, []key{{"Show everybody", p.Key.data(s.ChatID, everybody)}})
	case page.Attention > 0:
		v.rows = append(v.rows, []key{{fmt.Sprintf("⚠️ Need attention: %d", page.Attention), p.Key.data(s.ChatID, button{do: buttonAttention})}})
	}
	end := seconds(v.until)
	for _, one := range page.People {
		v.rows = append(v.rows, []key{{one.label(), p.Key.data(s.ChatID, button{do: buttonCard, arg: one.Number, end: end})}})
	}
	var last []key
	if page.Page > 0 {
		last = append(last, key{"◀", p.Key.data(s.ChatID, button{do: do, arg: page.Page - 1})})
	}
	last = append(last, p.back(s))
	if page.Page+1 < page.Pages {
		last = append(last, key{"▶", p.Key.data(s.ChatID, button{do: do, arg: page.Page + 1})})
	}
	v.rows = append(v.rows, last)
	return v
}

// label is a person on a button.
func (p Person) label() string {
	switch {
	case p.Access != "":
		return p.Name + " · " + p.Access
	case p.Change:
		return p.Name + " · until " + p.Ends
	case p.Limit > 0:
		return fmt.Sprintf("%s · %d %%", p.Name, p.percent())
	}
	return p.Name
}

func (p Person) percent() int64 { return int64(100 * float64(p.Used) / float64(p.Limit)) }

// card shows one person.
func (p *Phone) card(s *Sender, one Person, now time.Time) *view {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n\nAccess: ", s.Label, one.Name)
	switch one.Access {
	case AccessOff:
		b.WriteString("turned off")
	case AccessEnded:
		b.WriteString("ended on " + one.Ends)
	case AccessBlocked:
		b.WriteString("blocked, the traffic limit is used up")
	default:
		b.WriteString("on")
	}
	if one.Ends != "" && one.Access != AccessEnded {
		b.WriteString(", until " + one.Ends)
	}
	fmt.Fprintf(&b, "\nTraffic: %s", size(float64(one.Used)))
	if one.Limit > 0 {
		fmt.Fprintf(&b, " of %s (%d %%)", size(float64(one.Limit)), one.percent())
	}
	if one.LimitDay > 0 {
		fmt.Fprintf(&b, ", counted from day %d of the month", one.LimitDay)
	} else {
		b.WriteString(" in 30 days")
	}
	if one.Torrents > 0 {
		b.WriteString("\nBitTorrent blocked in 7 days: " + connections(one.Torrents))
	}
	v := &view{text: b.String(), until: now.Add(questionFor)}
	do := byte(buttonPeople)
	if p.page.attention {
		do = buttonAttention
	}
	v.rows = [][]key{
		{{"Send the link and QR code", p.Key.data(s.ChatID, button{do: buttonPerson, arg: one.Number, end: seconds(v.until)})}},
		{{"Back to the list", p.Key.data(s.ChatID, button{do: do, arg: p.page.Page})}},
	}
	return v
}

func (p *Phone) help() string {
	text := `help

Status: open problems and the numbers of this server.
Services: what runs. You can restart one service.
Traffic: how much was used.`
	if p.Links {
		text += `
People and links: access, limits, and the link with its QR code. The link is the subscription when the server knows it.`
	}
	return text + `
Restart VPN, Restart server: both ask first.

Write anything, or /menu, and the buttons come to the end of the chat. Every server has a message of its own. A screen goes back to the state after ` + short(questionFor) + `, and a link is deleted after ` + short(linkKept) + `. An answer takes a few seconds.`
}
