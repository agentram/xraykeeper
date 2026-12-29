package cli

import (
	"fmt"

	"github.com/jedib0t/go-pretty/v6/table"
	"github.com/jedib0t/go-pretty/v6/text"

	"xraykeeper/internal/model"
)

type serverProfileRow struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Port        int    `json:"port"`
	Network     string `json:"network"`
	Enabled     bool   `json:"enabled"`
	Primary     bool   `json:"primary"`
	Description string `json:"description"`
	Apps        string `json:"apps"`
	// Obfuscated is set for Hysteria2 with a password in front of it.
	Obfuscated bool `json:"obfuscated,omitempty"`
}

func serverProfileRows(srv model.Server, enabled map[string]bool) []serverProfileRow {
	srv = srv.AfterDeploy()
	profiles := model.SupportedTransportProfiles()
	rows := make([]serverProfileRow, 0, len(profiles))
	primary := srv.NormalizedPrimaryProfile()
	for _, profile := range profiles {
		rows = append(rows, serverProfileRow{
			Name: profile.Name, Status: profile.Status, Port: srv.TransportProfilePort(profile.Name), Network: profile.Network(),
			Enabled: enabled[profile.Name], Primary: primary == profile.Name,
			Description: profile.Description, Apps: profile.Apps,
			Obfuscated: profile.Name == model.TransportProfileHysteria2 && srv.Hysteria2Obfs != "",
		})
	}
	return rows
}

func renderServerProfileTable(srv model.Server, enabled map[string]bool) string {
	tw := table.NewWriter()
	tw.SetStyle(table.StyleRounded)
	tw.SetColumnConfigs([]table.ColumnConfig{
		{Name: "Description", WidthMax: 58, WidthMaxEnforcer: text.WrapSoft},
	})
	tw.AppendHeader(table.Row{"Profile", "Status", "Port", "Enabled", "Primary", "Description"})
	for _, p := range serverProfileRows(srv, enabled) {
		on := yesDash(p.Enabled)
		if p.Enabled && p.Obfuscated {
			on = "yes, obfuscated"
		}
		tw.AppendRow(table.Row{
			p.Name,
			p.Status,
			fmt.Sprintf("%d/%s", p.Port, p.Network),
			on,
			yesDash(p.Primary),
			p.Description + "\nApps: " + p.Apps,
		})
	}
	return tw.Render()
}

func yesDash(v bool) string {
	if v {
		return "yes"
	}
	return "-"
}
