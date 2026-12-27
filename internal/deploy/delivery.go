package deploy

import (
	"strconv"
	"strings"

	"xraykeeper/internal/subscription"
)

// DeliveryListen is the loopback address of the delivery service inside the web container's
// network namespace. Only nginx in that namespace can reach it.
const DeliveryListen = "127.0.0.1:8088"

// RemoteDeliveryDir holds bundles pushed from the control workspace and invitation state.
const RemoteDeliveryDir = RemoteDir + "/delivery"

const deliveryService = `  xraykeeper-delivery:
    image: ${XRAYKEEPER_AGENT_IMAGE}
    container_name: xraykeeper-delivery
    restart: unless-stopped
    command: ["/usr/local/bin/xraykeeper-agent", "delivery", "--listen", "` + DeliveryListen + `", "--bundle-dir", "/srv/delivery/bundles", "--invite-dir", "/srv/delivery/invites"]
    network_mode: "service:xraykeeper-web"
    # XRAYKEEPER_DELIVERY_ENVIRONMENT
    read_only: true
    cap_drop:
      - ALL
    # The files on the server belong to the account that deploys.
    cap_add:
      - DAC_OVERRIDE
    security_opt:
      - no-new-privileges:true
    pids_limit: 512
    mem_limit: 256m
    oom_score_adj: 200
    volumes:
      - ./agent/xraykeeper-agent:/usr/local/bin/xraykeeper-agent:ro
      - ./delivery/bundles:/srv/delivery/bundles:ro
      - ./delivery/invites:/srv/delivery/invites
    depends_on:
      - xraykeeper-web
    logging:
      driver: json-file
      options:
        max-size: "5m"
        max-file: "3"

`

// injectSubscriptionDelivery adds the delivery service. It learns its public address from here,
// because the name in a request can be anything.
func injectSubscriptionDelivery(compose []byte, origin string) []byte {
	environment := ""
	if origin != "" {
		environment = "    environment:\n      " + subscription.PublicOriginEnv + ": " + strconv.Quote(origin) + "\n"
	}
	service := strings.Replace(deliveryService, "    # XRAYKEEPER_DELIVERY_ENVIRONMENT\n", environment, 1)
	marker := "  # XRAYKEEPER_CAMOUFLAGE_WEB_SERVICE\n"
	return []byte(strings.Replace(string(compose), marker, service+marker, 1))
}

// deliveryLocations replace the way to unknown pages. Everything that is not a file of the site goes to
// the delivery service, so an address without a valid link has the answer of any unknown page, and the
// apps still learn from the 404 that a subscription is gone. X-Forwarded-For tells the service that
// the request came from outside.
// A page that is a file never reads the body of a request. So the service gets it unbuffered and answers one
// that never ends, where nginx would hang up without a word. Only a body without a length that is too large
// becomes a 404 here: with a length, nginx refuses it (413) on every site. While the service is down the
// answer stays 502, because a 404 would tell the apps that their subscription is gone.
// Nothing is logged: subscription URLs and activation bodies are credentials.
const deliveryLocations = `  location / {
    try_files $uri $uri/ @delivery;
    error_log /dev/null emerg;
  }

  location = /404.html {
    error_log /dev/null emerg;
  }

  location @delivery {
    proxy_pass http://` + DeliveryListen + `;
    proxy_set_header X-Forwarded-For unknown;
    proxy_intercept_errors on;
    proxy_http_version 1.1;
    proxy_request_buffering off;
    error_page 404 /404.html;
    error_page 400 413 431 =404 /404.html;
    error_log /dev/null emerg;
  }
`

const siteLocation = `  location / {
    try_files $uri $uri/ /index.html;
  }
`

func withDeliveryLocations(nginx []byte) []byte {
	return []byte(strings.Replace(string(nginx), siteLocation, deliveryLocations, 1))
}
