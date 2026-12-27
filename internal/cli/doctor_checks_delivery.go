package cli

import (
	"fmt"
	"strings"
	"time"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/doctor"
	"xraykeeper/internal/model"
	"xraykeeper/internal/ssh"
)

const deliveryCheckName = "Subscription delivery"

// deliveryProbePath is a subscription path that never matches a published bundle.
const deliveryProbePath = "/sub/probe/invalid"

// buildDeliveryProbeCommand asks the delivery service itself, from the network of the web container,
// and then for an unknown link over HTTPS on the server. That request resolves the domain to loopback,
// so it passes through Xray, the web server and the delivery service with the real certificate,
// independent of the operator's network. From outside the service never says that it is there.
func buildDeliveryProbeCommand(domain string) string {
	health := "http://" + deploy.DeliveryListen + "/health"
	return strings.Join([]string{
		"set -u",
		fmt.Sprintf(`echo "DELIVERY_HEALTH=$(sudo -n docker exec xraykeeper-web sh -c %s 2>/dev/null | head -n1)"`, shellQuote("wget -q -T 5 -O - "+health+" || curl -fsS -m 5 "+health)),
		fmt.Sprintf(`echo "DELIVERY_SUB_CODE=$(curl -sS --max-time 8 --resolve %s -o /dev/null -w '%%{http_code}' %s 2>/dev/null)"`, shellQuote(domain+":443:127.0.0.1"), shellQuote("https://"+domain+deliveryProbePath)),
	}, "; ")
}

// checkSubscriptionDelivery verifies that node-hosted subscription delivery answers through the
// web origin: the service is healthy, and an unknown subscription path has a 404. Without the
// delivery routes the site answers it with its first page.
func (a *App) checkSubscriptionDelivery(runner *ssh.Runner, cfg ssh.Config, srv model.Server) doctor.Check {
	check := doctor.Check{
		Name:    deliveryCheckName,
		Status:  doctor.StatusPass,
		Message: "subscription delivery answers over HTTPS",
	}
	if err := validateDeliveryHost(srv); err != nil {
		check.Status = doctor.StatusFail
		check.Message = "subscription delivery is enabled but this server cannot host it"
		check.Details = []string{err.Error()}
		check.Hint = fmt.Sprintf("Give the server a domain and REALITY or the TLS profile on port 443, or run `xraykeeper server delivery %s --disable`.", srv.Name)
		return check
	}
	res, err := a.execRemote(runner, cfg, 25*time.Second, buildDeliveryProbeCommand(strings.TrimSpace(srv.Domain)))
	if err != nil {
		check.Status = doctor.StatusWarn
		check.Message = "could not probe subscription delivery on the server"
		check.Details = []string{err.Error()}
		check.Hint = "Verify that curl is installed on the server, then rerun `xraykeeper doctor`."
		return check
	}
	kv := doctor.ParseKV(res.Stdout)
	healthy := strings.TrimSpace(kv["DELIVERY_HEALTH"]) == "ok"
	subCode := kvOr(kv, "DELIVERY_SUB_CODE", "000")
	check.Details = []string{fmt.Sprintf("healthy=%t", healthy), "unknown_subscription=" + subCode}
	if healthy && subCode == "404" {
		return check
	}
	check.Status = doctor.StatusFail
	switch {
	case subCode == "000":
		check.Message = "the web origin does not answer over HTTPS"
	case !healthy:
		check.Message = "the web origin answers, but the delivery service does not"
	default:
		check.Message = "the delivery service runs, but subscription paths are not served by it"
	}
	check.Hint = fmt.Sprintf("Run `xraykeeper deploy %s` to recreate the web and delivery containers (a restarted web container can leave delivery detached), then rerun `xraykeeper doctor %s`.", srv.Name, srv.Name)
	return check
}
