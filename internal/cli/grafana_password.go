package cli

import (
	"fmt"
	"time"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/model"
)

// startMonitoring starts Prometheus and Grafana. A Grafana that never ran gets a password of its own first, and the
// workspace keeps it, so the next deploy does not write the default one again.
func (a *App) startMonitoring(srv model.Server, operation string) error {
	runner := a.newRunner(operation)
	if !a.dryRun && !a.offlineSSH {
		if err := a.keepServerSettings(srv); err != nil {
			return err
		}
		settings, err := a.settingsOf(srv)
		if err != nil {
			return err
		}
		if settings.get(setGrafanaPassword) == deploy.DefaultGrafanaPassword {
			quiet := a.newRunner(operation)
			quiet.HideOutput = true
			res, err := a.execRemote(quiet, sshFromServer(srv), 30*time.Second, deploy.NewGrafanaPasswordCommand())
			if err != nil {
				return fmt.Errorf("set the password of Grafana on %s: %w", srv.Name, err)
			}
			password, err := deploy.ParseNewGrafanaPassword(res.Stdout)
			if err != nil {
				return fmt.Errorf("set the password of Grafana on %s: %w", srv.Name, err)
			}
			if password != "" && password != deploy.DefaultGrafanaPassword {
				if err := a.saveSettings(srv, map[string]string{setGrafanaPassword: password}, false); err != nil {
					return fmt.Errorf("save the password of Grafana of %s: %w", srv.Name, err)
				}
				fmt.Fprintf(a.output(), "Grafana of %s has its own password; to see it, run on the server: sudo grep GRAFANA_ADMIN %s/.env\n", srv.Name, deploy.RemoteDir)
			}
		}
	}
	return deploy.MonitoringUpRemote(a.ctx, runner, sshFromServer(srv))
}
