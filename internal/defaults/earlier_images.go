package defaults

// EarlierImages were the defaults of earlier releases. A server that has one of them did not choose it,
// so it follows the next release. scripts/versions.py adds the images that it replaces.
var EarlierImages = []string{
	"haproxy:3.2.29-alpine3.25",
	"alpine:3.25.1",
	"prom/prometheus:v3.17.0",
	"prom/alertmanager:v0.35.1",
	"grafana/grafana:12.4.18",
	"prom/node-exporter:v1.13.1",
	"ghcr.io/google/cadvisor:0.61.1",
	"ghcr.io/google/cadvisor:0.61.1@sha256:4929b70e82079d001d0028b85d6a4dd25ad4666b719455c9542b983489963916",
}
