package cli

import (
	"strings"
	"time"

	"xraykeeper/internal/backup"
	"xraykeeper/internal/deploy"
	"xraykeeper/internal/model"
)

// These are the values in "data" of --json; docs/scripts.md lists them. A field keeps its name and
// meaning, and none of them holds a key.

type serverData struct {
	Name         string     `json:"name"`
	Role         string     `json:"role"`
	Host         string     `json:"host"`
	Domain       string     `json:"domain"`
	Country      string     `json:"country"`
	InUse        bool       `json:"in_use"`
	SSHUser      string     `json:"ssh_user"`
	SSHPort      int        `json:"ssh_port"`
	XrayVersion  string     `json:"xray_version"`
	Profile      string     `json:"primary_profile"`
	Profiles     []string   `json:"profiles"`
	LastDeployAt *time.Time `json:"last_deploy_at,omitempty"`
}

func serverList(servers []model.Server) map[string]any {
	rows := make([]serverData, len(servers))
	for i, s := range servers {
		rows[i] = serverData{Name: s.Name, Role: s.NormalizedRole(), Host: s.Host, Domain: s.Domain, Country: s.Country, InUse: s.Enabled, SSHUser: s.SSHUser, SSHPort: s.SSHPort,
			XrayVersion: s.XrayVersion, Profile: s.NormalizedPrimaryProfile(), Profiles: s.NormalizedEnabledProfiles(), LastDeployAt: s.LastDeployAt}
	}
	return map[string]any{"servers": rows}
}

type settingData struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Default bool   `json:"default"`
	// Terminal is set for a value of this terminal, which counts for one command only.
	Terminal bool `json:"terminal,omitempty"`
	// Pending is set when the server gets the value with the next deploy.
	Pending bool `json:"pending,omitempty"`
}

func settingsData(srv model.Server, settings deploySettings) map[string]any {
	named := func(names []string, name string) bool {
		for _, n := range names {
			if n == name {
				return true
			}
		}
		return false
	}
	now := settings.onlyNow()
	rows := make([]settingData, len(deploySettingList))
	for i, s := range deploySettingList {
		value := settings.get(s.name)
		rows[i] = settingData{Name: s.name, Value: s.show(value), Default: value == s.fallback, Terminal: named(now, s.name), Pending: named(settings.pending, s.name)}
	}
	return map[string]any{"server": srv.Name, "settings": rows}
}

func backendList(proxy string, mappings []model.ProxyBackend) map[string]any {
	type row struct {
		Server   string `json:"server"`
		Priority int    `json:"priority"`
		Enabled  bool   `json:"enabled"`
	}
	rows := make([]row, len(mappings))
	for i, m := range mappings {
		rows[i] = row{Priority: m.Priority, Enabled: m.Enabled}
		if m.BackendServer != nil {
			rows[i].Server = m.BackendServer.Name
		}
	}
	return map[string]any{"proxy": proxy, "backends": rows}
}

type backupData struct {
	Created time.Time `json:"created"`
	Reason  string    `json:"reason"`
	Bytes   int64     `json:"bytes"`
	Path    string    `json:"path"`
}

func backupList(archives []backup.Archive) []backupData {
	rows := make([]backupData, len(archives))
	for i, b := range archives {
		rows[i] = backupData{b.Created.UTC(), b.Reason.Label(), b.Size, b.Path}
	}
	return rows
}

type userData struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	// State is ok, expiring, expired, disabled or blocked.
	State      string `json:"state"`
	Enabled    bool   `json:"enabled"`
	ExpiryDate string `json:"expiry_date,omitempty"`
	// Renewal is the period by which the end date moves on by itself.
	Renewal string `json:"renewal,omitempty"`
	// QuotaDay is the day of the month from which the traffic counts; 0 means the last 30 days.
	QuotaDay int `json:"quota_day"`
	// QuotaBytes and UsedBytes are missing when the server did not answer.
	QuotaBytes *int64 `json:"quota_bytes,omitempty"`
	UsedBytes  *int64 `json:"used_bytes,omitempty"`
	// SourceNetworks counts the networks of the last 24 hours. It is missing when the server does not say it.
	SourceNetworks *int `json:"source_networks,omitempty"`
	ManyNetworks   bool `json:"many_networks,omitempty"`
}

func userList(users []model.User, quotaByEmail map[string]model.QuotaUserStatus, networks map[string]int, now time.Time) []userData {
	rows := make([]userData, len(users))
	for i, u := range users {
		quota, known := quotaByEmail[strings.TrimSpace(u.Email)]
		days, ends := model.DaysUntilExpiry(u.ServerExpiry(), now)
		rows[i] = userData{Username: u.Username, Email: u.Email, Enabled: u.Enabled, ExpiryDate: model.ExpiryDateString(u.ExpiryDate), QuotaDay: u.QuotaDay,
			State: userOperationalState(quota.BlockedByQuota, model.IsExpiredAt(u.ExpiryDate, now), model.IsEffectivelyEnabled(u.Enabled, u.ExpiryDate, now), ends, days)}
		if u.Renewal != "" {
			rows[i].Renewal = u.Renewal.Period()
		}
		if known {
			rows[i].QuotaBytes, rows[i].UsedBytes = &quota.Window30DQuotaByte, &quota.Window30DUsageByte
		}
		if count, known := networks[strings.TrimSpace(u.Email)]; known {
			rows[i].SourceNetworks, rows[i].ManyNetworks = &count, count > unusualNetworks
		}
	}
	return rows
}

type trafficData struct {
	Username      string `json:"username,omitempty"`
	Email         string `json:"email"`
	UplinkBytes   int64  `json:"uplink_bytes"`
	DownlinkBytes int64  `json:"downlink_bytes"`
}

type subscriptionData struct {
	Username string `json:"username"`
	ID       string `json:"id"`
	// State is active, disabled or "no available profiles".
	State     string     `json:"state"`
	Profiles  int        `json:"profiles"`
	Revision  string     `json:"revision"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

func imageList(server string, images []deploy.OldImage, removed bool) map[string]any {
	type row struct {
		Name  string `json:"name"`
		Bytes int64  `json:"bytes"`
	}
	rows := make([]row, len(images))
	for i, image := range images {
		rows[i] = row{image.Name, image.Bytes}
	}
	return map[string]any{"server": server, "removed": removed, "images": rows}
}
