package defaults

import "strings"

// The digest names the exact image for every platform, so a tag that somebody moves changes nothing here.
// scripts/versions.py keeps versions and digests current.
const (
	DefaultXrayVersion       = "26.12.22"
	defaultXrayDigest        = "sha256:79bff179bca033e4ffd65b44ff194561330e1514ebf55a9da44aadd6a195afb7"
	DefaultXrayImageRepo     = "ghcr.io/xtls/xray-core"
	DefaultAgentImage        = "alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
	DefaultTelegramBotImage  = "alpine:3.25.1@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
	DefaultWebImage          = "nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce"
	DefaultHAProxyImage      = "haproxy:3.2.29-alpine3.25@sha256:b0277d2d1dd31051fc74fe5f81b3ed1c9df10046b43a5ec3cf7eb3ce1e7a7d62"
	DefaultPrometheusImage   = "prom/prometheus:v3.17.0@sha256:a6f2ddb4d32d78318cb4b13444db5bc15121785be19b74599ae1067a9a20761c"
	DefaultAlertmanagerImage = "prom/alertmanager:v0.35.1@sha256:4e3d029e69c7f61dd53a2b31a3dc427a2b81736cffca185c0854075e07969e36"
	DefaultGrafanaImage      = "grafana/grafana:12.4.18@sha256:89a5cff883122647a8e6bedd628d747264cc657c0bdedc04e9e281388bff8dcc"
	DefaultNodeExporterImage = "prom/node-exporter:v1.13.1@sha256:7296504d4ada44b7d7ab4431e27e9f9900d8488f8d55842f4b12ae2704e16dfe"
	DefaultCAdvisorImage     = "ghcr.io/google/cadvisor:0.62.0@sha256:9147ad910480c9e00cc47cd5519b9477de2e91c643faa9f85f1226cb3a23d8f3"
)

// DefaultXrayImage returns the image of an Xray version. The digest is known for the default version only.
func DefaultXrayImage(version string) string {
	version = strings.TrimSpace(version)
	if version == "" {
		version = DefaultXrayVersion
	}
	image := DefaultXrayImageRepo + ":" + version
	if version == DefaultXrayVersion {
		image += "@" + defaultXrayDigest
	}
	return image
}

// WithoutDigest returns an image as a person knows it.
func WithoutDigest(image string) string {
	image, _, _ = strings.Cut(image, "@")
	return image
}

// SameImage tells whether two references name the same image. Releases before 2.4.0 deployed by tag only,
// so a reference without a digest is the same as one with it.
func SameImage(a, b string) bool {
	_, digestA, pinnedA := strings.Cut(a, "@")
	_, digestB, pinnedB := strings.Cut(b, "@")
	return WithoutDigest(a) == WithoutDigest(b) && (!pinnedA || !pinnedB || digestA == digestB)
}
