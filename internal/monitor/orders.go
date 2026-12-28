package monitor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// What the service can order from root. This list is all of it, also for a service that somebody took over.
const (
	OrderRestartVPN    = "restart-vpn"
	OrderRestartServer = "restart-server"
	OrderPeople        = "people"
	OrderLink          = "link"
	OrderTraffic       = "traffic"
	OrderRestartOne    = "restart-service"
)

// orderServices are the services that can be restarted one by one. An order has only the place in this list, which
// is inside buttons that are in chats already, so the places stay.
var orderServices = []string{serviceXray, serviceHAProxy, serviceAgent, serviceWeb, serviceDelivery}

// orderLimits are how often root does something. They are guesses; root counts, not the service.
var orderLimits = map[string]struct {
	times  int
	within time.Duration
}{
	OrderRestartServer: {1, time.Hour},
	OrderRestartVPN:    {3, time.Hour},
	OrderPeople:        {200, 24 * time.Hour},
	OrderLink:          {30, 24 * time.Hour},
	OrderTraffic:       {200, 24 * time.Hour},
	OrderRestartOne:    {6, time.Hour},
}

const (
	ordersKept   = 24 * time.Hour
	orderAtMost  = 4 << 10 // bytes
	ordersPerRun = 10
	// AnswersKept is how long an answer stays when no other order comes.
	AnswersKept = time.Minute
)

// Order is what the service writes. Nothing of it gets into a command or a path.
type Order struct {
	// ID comes from the code of the button for a restart, so that one press can never work twice.
	ID string    `json:"id"`
	At time.Time `json:"at"`
	Do string    `json:"do"`
	// Page is a page of people, and Person one of them; see personNumber.
	Page   uint32 `json:"page,omitempty"`
	Person uint32 `json:"person,omitempty"`
	// Attention leaves only the people who need it on the pages.
	Attention bool `json:"attention,omitempty"`
	// Service is a place in orderServices.
	Service uint32 `json:"service,omitempty"`
}

// How an order ended.
const (
	OrderDone     = "done"
	OrderFailed   = "failed"
	OrderOff      = "off"      // not allowed on this server
	OrderAgain    = "again"    // it was done already
	OrderTooMany  = "too_many" // the limit
	OrderBusy     = "busy"     // a command changes the server
	OrderPackages = "packages" // packages are being installed
	OrderStopped  = "stopped"  // a person stopped the VPN, or it is not here
	OrderDocker   = "docker"   // Docker does not run
	OrderDisk     = "disk"     // the order cannot be noted
	OrderNobody   = "nobody"   // the person is not on the server any more
	OrderPartly   = "partly"   // only Xray or only HAProxy was restarted, the other one does not run
	OrderNotUp    = "not_up"   // the VPN does not stay up, and nobody stopped it
	OrderDeploy   = "deploy"   // the server runs with other settings than the ones of the link
)

// Answer is what root writes for the service.
type Answer struct {
	Result string `json:"result"`
	// The page of people.
	Page   uint32   `json:"page,omitempty"`
	Pages  uint32   `json:"pages,omitempty"`
	People []Person `json:"people,omitempty"`
	// Attention is how many people need it.
	Attention int `json:"attention,omitempty"`
	// The traffic of today and in all.
	Today *Use `json:"today,omitempty"`
	Total *Use `json:"total,omitempty"`
	// The link of one person.
	Link *PersonLink `json:"link,omitempty"`
}

// done is an order that root noted before it did it.
type done struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
	Do string    `json:"do"`
}

// Orderer does what the service ordered. It runs as root.
type Orderer struct {
	Repairer         // how it restarts a container
	People   Peoples // whose links it can make
	Config   Config  // what is allowed on this server
	Owner    uint32  // the user of the service
	Orders   string  // the folder of the service
	Answers  string  // the folder of root
	Done     string  // the file with what was done
}

var orderID = regexp.MustCompile(`^[0-9a-f]{20}$`)

// Run does what waits in the folder.
func (o Orderer) Run(ctx context.Context) error {
	if err := CleanAnswers(o.Answers, o.Now()); err != nil {
		return err
	}
	names, err := filepath.Glob(filepath.Join(o.Orders, "*.json"))
	if err != nil {
		return err
	}
	var failed error
	for i, path := range names {
		if i == ordersPerRun {
			break // systemd starts this program again while something waits
		}
		order, err := o.take(path)
		if err != nil {
			// The name and the text come from the service, so neither is repeated here.
			o.Logger.Warn("an order was refused", "error", err)
			continue
		}
		answer := o.do(ctx, order)
		o.Logger.Info("order", "do", order.Do, "result", answer.Result)
		if order.Do == OrderRestartServer && answer.Result == OrderDone {
			continue // the restart itself is the answer
		}
		failed = errors.Join(failed, writeJSON(filepath.Join(o.Answers, order.ID+".json"), answer, 0o640))
	}
	return failed
}

// take removes an order from the folder and returns it. What the service wrote cannot be trusted.
func (o Orderer) take(path string) (Order, error) {
	var order Order
	file, err := openOwned(path, o.Owner, orderAtMost)
	// First, so that nothing is done twice when this program is stopped in the middle. RemoveAll, because
	// a folder with such a name would start this program for ever; it follows no links.
	if removed := os.RemoveAll(path); removed != nil {
		if file != nil {
			_ = file.Close()
		}
		return order, errors.New("it cannot be removed")
	}
	if err != nil {
		return order, errors.New("it is not a small file of the service")
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, orderAtMost))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&order) != nil || decoder.More() {
		return order, errors.New("it is no order")
	}
	if _, known := orderLimits[order.Do]; !known || !orderID.MatchString(order.ID) || filepath.Base(path) != order.ID+".json" {
		return order, errors.New("it is no order")
	}
	if age := o.Now().Sub(order.At); age < -requestAge || age > requestAge {
		return order, errors.New("it is too old")
	}
	return order, nil
}

func (o Orderer) do(ctx context.Context, order Order) Answer {
	people := order.Do == OrderPeople || order.Do == OrderLink || order.Do == OrderTraffic
	if !o.Config.Remote || people && !o.Config.Links {
		return Answer{Result: OrderOff}
	}
	var before []done
	if err := readJSON(o.Done, &before); err != nil && !errors.Is(err, os.ErrNotExist) {
		o.Logger.Error("without the list of what was done nothing is done", "error", err)
		return Answer{Result: OrderDisk}
	}
	now, lately := o.Now(), 0
	// Something from the future was noted before the clock went back. Its button must not work again.
	before = slices.DeleteFunc(before, func(d done) bool { return now.Sub(d.At) > ordersKept })
	limit := orderLimits[order.Do]
	for _, d := range before {
		if d.ID == order.ID {
			return Answer{Result: OrderAgain}
		}
		// A small jump of the clock counts, a large one would close the way for ever.
		if age := now.Sub(d.At); d.Do == order.Do && age < limit.within && age > -ordersKept {
			lately++
		}
	}
	if lately >= limit.times {
		return Answer{Result: OrderTooMany}
	}
	if !people {
		release, err := lockFile(o.LockPath)
		if err != nil {
			return Answer{Result: OrderBusy}
		}
		defer release()
	}
	if o.dockerIsDown(ctx) && order.Do != OrderRestartServer {
		return Answer{Result: OrderDocker} // a connection to its socket would start it, also one that a person stopped
	}
	if order.Do == OrderRestartServer {
		for _, path := range o.PackageLocks {
			if held, err := lockHeld(path); held || err != nil {
				return Answer{Result: OrderPackages}
			}
		}
	}
	// On the disk before it happens: after the restart the same press can come again.
	if err := o.note(append(before, done{ID: order.ID, At: now.UTC(), Do: order.Do})); err != nil {
		o.Logger.Error("an order cannot be noted, so it is not done", "error", err)
		return Answer{Result: OrderDisk}
	}
	switch order.Do {
	case OrderRestartVPN:
		return Answer{Result: o.restartVPN(ctx)}
	case OrderRestartServer:
		return Answer{Result: o.restartServer(ctx)}
	case OrderPeople:
		return o.People.page(ctx, order.Page, order.Attention)
	case OrderLink:
		return o.People.link(ctx, order.Person)
	case OrderTraffic:
		return o.People.traffic(ctx)
	case OrderRestartOne:
		return Answer{Result: o.restartOnly(ctx, order.Service)}
	}
	return Answer{Result: OrderFailed}
}

func (o Orderer) note(all []done) error {
	if err := writeJSON(o.Done, all, 0o600); err != nil {
		return err
	}
	return syncDir(filepath.Dir(o.Done))
}

// dockerIsDown reports whether systemd knows that Docker does not run.
func (o Orderer) dockerIsDown(ctx context.Context) bool {
	return Collector{Answer: logTimeout, Systemctl: o.Systemctl}.dockerIsDown(ctx)
}

// restartOnly restarts one service.
func (o Orderer) restartOnly(ctx context.Context, place uint32) string {
	if int(place) >= len(orderServices) {
		return OrderFailed
	}
	result, _ := o.restartService(ctx, o.docker(), orderServices[place])
	return result
}

// restartService restarts a service that is ours and runs. here is false when this server does not have it.
func (o Orderer) restartService(ctx context.Context, client *http.Client, service string) (result string, here bool) {
	details, err := o.find(ctx, client, service)
	var status statusError
	switch {
	case errors.Is(err, errNotOurs), errors.As(err, &status) && status == http.StatusNotFound:
		return OrderStopped, false
	case errors.Is(err, errStopped):
		return OrderStopped, true
	case errors.Is(err, errNotUp):
		return OrderNotUp, true
	case err != nil:
		o.Logger.Error("restart", "service", service, "error", err)
		return OrderFailed, true
	case o.restartNow(ctx, client, service, details).Result != Repaired:
		return OrderFailed, true
	}
	return OrderDone, true
}

// restartVPN restarts what people are connected to: Xray, and HAProxy on an entry server. What a person
// stopped stays stopped. It is done only when everything that belongs to this server was restarted.
func (o Orderer) restartVPN(ctx context.Context) string {
	client := o.docker()
	restarted, stopped, notUp := 0, 0, 0
	for _, service := range []string{serviceXray, serviceHAProxy} {
		result, here := o.restartService(ctx, client, service)
		switch {
		case !here:
		case result == OrderStopped:
			stopped++
		case result == OrderNotUp:
			notUp++
		case result == OrderFailed:
			return OrderFailed
		default:
			restarted++
		}
	}
	switch {
	case restarted > 0 && stopped+notUp > 0:
		return OrderPartly
	case restarted > 0:
		return OrderDone
	case notUp > 0:
		return OrderNotUp
	}
	return OrderStopped
}

// restartServer does what `systemctl reboot` does (see systemctl(1)), but without asking logind, which would
// want more rights than this unit has.
func (o Orderer) restartServer(ctx context.Context) string {
	if _, err := o.Systemctl(ctx, "start", "--no-block", "--job-mode=replace-irreversibly", "reboot.target"); err != nil {
		o.Logger.Error("restart of the server", "error", err)
		return OrderFailed
	}
	return OrderDone
}

// CleanAnswers removes the answers that are not newer than a time: they can hold a link.
func CleanAnswers(dir string, until time.Time) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	for _, entry := range entries {
		info, infoErr := entry.Info()
		if infoErr == nil && !info.ModTime().After(until) {
			// The timer and the orders clean at the same time now and then.
			if removed := os.Remove(filepath.Join(dir, entry.Name())); !errors.Is(removed, os.ErrNotExist) {
				err = errors.Join(err, removed)
			}
		}
	}
	return err
}

// readAnswer reads what root wrote about an order, when it did.
func readAnswer(dir, id string) (*Answer, error) {
	if !orderID.MatchString(id) {
		return nil, errors.New("not an order")
	}
	var answer Answer
	if err := readJSON(filepath.Join(dir, id+".json"), &answer); err != nil {
		return nil, err
	}
	return &answer, nil
}
