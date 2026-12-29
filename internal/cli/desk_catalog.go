package cli

import (
	"slices"
	"sort"
	"strings"

	"xraykeeper/internal/model"
	"xraykeeper/internal/operations"
	"xraykeeper/internal/subscription"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

var deskAreas = map[string]string{"user": "users", "group": "users", "subscription": "users", "server": "servers", "deploy": "servers", "restart": "servers", "update": "servers", "config": "servers", "stats": "overview", "doctor": "servers", "observe": "activity", "monitor": "servers", "logs": "servers", "version": "settings"}
var deskRead = map[string]bool{
	"subscription.list": true, "subscription.info": true, "group.list": true, "group.show": true,
	"server.inspect": true, "server.settings": true, "server.test": true, "server.backup.list": true, "server.list": true, "server.status": true, "server.profile.list": true, "server.backend.list": true, "server.reality.check": true, "server.reality.suggest": true, "server.logs": true, "server.monitor.status": true,
	"user.list": true, "user.show": true, "user.top": true, "user.link": true, "user.diagnose": true, "user.debug.list": true, "user.debug.show": true, "user.plan": true, "user.probe": true,
	"stats": true, "stats.user": true, "config.render": true, "config.validate": true, "doctor": true, "update": true, "observe.status": true, "monitor.status": true, "logs": true, "version": true, "subscription.serve": true, "observe.run": true,
}
var deskTitles = map[string]string{
	"server.subscription": "Publish server in subscriptions", "server.delivery": "Serve subscriptions from server", "subscription.sync": "Refresh subscriptions",
	"user.subscription.create": "Create subscription", "user.subscription.disable": "Disable VPN and subscription",
	"user.subscription.issue": "Issue subscription access", "subscription.list": "Subscription status",
	"subscription.info": "Support contact and announcement", "subscription.set-info": "Change support contact and announcement",

	"group.list": "Groups", "group.show": "Group", "group.create": "Create group", "group.rename": "Rename group", "group.remove": "Remove group", "group.servers": "Change servers of a group", "group.users": "Change people of a group",
	"user.invite": "Create setup code", "user.add": "Add user", "user.rm": "Delete user", "user.enable": "Enable access", "user.disable": "Disable access", "user.quota-set": "Change traffic limit", "user.quota-reset": "Remove traffic block", "user.expiry-set": "Set access end date", "user.expiry-clear": "Remove access end date",
	"user.many.add": "Add several users", "user.many.rm": "Delete several users", "user.many.enable": "Enable access of several users", "user.many.disable": "Disable access of several users", "user.many.quota-set": "Change traffic limit of several users", "user.many.quota-period": "Choose the traffic period of several users", "user.many.expiry-set": "Set access end date of several users", "user.many.expiry-clear": "Remove access end date of several users",
	"user.new-link": "Give a new link", "user.link": "Show connection link", "user.qr": "Save QR image", "user.export": "Export access", "user.reconcile": "Repair user records", "user.plan": "Review access change", "user.show": "User details", "user.list": "Users", "user.top": "Traffic leaders", "user.probe": "Check connection", "user.diagnose": "Explain connection problem",
	"user.debug.start": "Start detailed recording", "user.debug.stop": "Stop detailed recording", "user.debug.list": "Active recordings", "user.debug.show": "Connection recording",
	"user.subscription.export": "Export profile list", "user.subscription.publish": "Publish profile list", "subscription.invite": "Create setup code", "subscription.revoke": "Revoke profile updates", "subscription.serve": "Start profile delivery",
	"server.ha-apply": "Apply HA configuration", "server.inspect": "Check server address", "server.test": "Check SSH access", "server.add": "Add server", "server.init": "Install XrayKeeper", "server.list": "Servers", "server.status": "Check services", "server.backup": "Create backup", "server.backup.list": "Backups", "server.free-space": "Remove old images", "server.protect": "Protect server", "server.restore": "Restore backup", "server.cleanup": "Remove XrayKeeper from server", "server.logs": "View logs",
	"server.set-ssh": "Update SSH access", "server.set-host": "Change server address", "server.remove": "Remove server from XrayKeeper", "server.disable": "Take server out of use", "server.enable": "Take server into use", "server.set-xray-version": "Change Xray version", "server.settings": "Deploy settings", "server.set-settings": "Change deploy settings", "server.take-over": "Go on from this computer", "server.set-reality-target": "Change connection destination", "server.set-reality-min-client-version": "Set client compatibility", "server.reality.check": "Check connection destination", "server.reality.suggest": "Suggest connection destination", "server.set-country": "Set server country", "server.set-domain": "Set server domain", "server.certificate": "Get TLS certificate",
	"server.profile.list": "Connection methods", "server.profile.enable": "Enable connection method", "server.profile.disable": "Disable connection method", "server.profile.switch": "Choose default connection method", "server.profile.port": "Change port of connection method", "server.profile.obfuscation": "Change obfuscation of Hysteria2", "server.rotate-keys": "Prepare new keys",
	"server.backend.attach": "Add backend", "server.backend.detach": "Remove backend", "server.backend.list": "Backend pool",
	"server.monitor.up": "Enable server monitoring", "server.monitor.down": "Stop server monitoring", "server.monitor.status": "Monitoring status", "server.monitor.telegram-setup": "Set up Telegram alerts",
	"deploy": "Apply server configuration", "restart": "Restart services", "update": "Check for updates", "update.apply": "Update servers", "doctor": "Find connection problems", "config.render": "Preview server configuration", "config.validate": "Validate configuration", "stats": "Traffic totals", "stats.user": "Daily traffic", "stats.sync": "Refresh traffic",
	"monitor.status": "Problems found by servers", "monitor.on": "Turn on monitoring", "monitor.off": "Turn off monitoring", "monitor.test": "Send a test message", "monitor.mute": "Keep messages back", "logs": "Logs of all servers",
	"observe.status": "Check history", "observe.run": "Start continuous checks", "observe.install": "Install diagnostic tool", "observe.tool-set": "Choose diagnostic tool", "observe.policy.add": "Add custom checks", "observe.policy.pause": "Pause custom checks", "observe.policy.rm": "Remove custom checks", "observe.once": "Run custom checks", "observe.diagnose": "Run advanced diagnostics", "version": "Application version",
}

func actionID(command *cobra.Command) string {
	return strings.ReplaceAll(strings.TrimPrefix(command.CommandPath(), "xraykeeper "), " ", ".")
}
func secretField(name string) bool {
	for _, word := range []string{"password", "token", "private-key", "encryption", "uuid", "email", "present-address"} {
		if strings.Contains(name, word) {
			return true
		}
	}
	return false
}

// terminalOnly reports commands that are not operations of the Desk. A copy of the workspace needs a
// password, which must not get into a plan, and an import replaces the workspace under the worker. An
// adopted server is reviewed before it is saved, and a plan has no place for what the server answered.
// The command that changes the bot of `monitor` needs its token, which must not get into a plan either. `user extend` and `user quota-period` start the operations for several people themselves.
func terminalOnly(cmd *cobra.Command) bool {
	return cmd.Name() == "machine" || cmd.Name() == "adopt" || cmd.Name() == "setup" || cmd.Name() == "links" || cmd.Name() == "extend" || cmd.Name() == "quota-period" && cmd.Parent().Name() == "user" || cmd.HasParent() && cmd.Parent().Name() == "workspace" ||
		cmd.HasParent() && cmd.Parent().Name() == "monitor" && cmd.Parent().Parent() == cmd.Root() && !slices.Contains([]string{"status", "on", "off", "test", "mute"}, cmd.Name())
}

// deskOnly are operations of the Desk that a terminal does without one: there they ask for a bot, take several
// servers and lock one after another.
var deskOnly = map[string]bool{"monitor.on": true, "monitor.off": true, "monitor.test": true, "monitor.mute": true}

// commandCatalog is also checked against the complete Cobra command tree.
func commandCatalog(root *cobra.Command) []operations.Action {
	result := []operations.Action{}
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		if cmd.RunE != nil && !terminalOnly(cmd) {
			id := actionID(cmd)
			title := deskTitles[id]
			if title == "" {
				title = cmd.Short
			}
			a := operations.Action{ID: id, Title: title, Area: deskAreas[strings.Split(id, ".")[0]], Description: cmd.Short, Mutation: !deskRead[id], Destructive: id == "server.backend.detach" || id == "user.reconcile" || id == "user.rm" || id == newLinkAction || id == "user.many.rm" || id == "server.cleanup" || id == "server.remove" || id == "server.restore" || id == protectAction || id == "subscription.revoke" || id == disableSubscription || id == "server.delivery", Fields: []operations.Field{}, Arguments: []operations.Field{}}
			cmd.Flags().VisitAll(func(flag *pflag.Flag) {
				if flag.Name == "help" || flag.Hidden && flag.Annotations[deskFlag] == nil || flag.Annotations[terminalFlag] != nil {
					return
				}
				// Desk shows its own QR code for issued subscription access.
				if (flag.Name == "qr" || flag.Name == "qr-file") && (id == createSubscription || id == "user.subscription.issue") {
					return
				}
				required := len(flag.Annotations[cobra.BashCompOneRequiredFlag])+len(flag.Annotations[neededFlag]) > 0
				secret := secretField(flag.Name)
				value := flag.DefValue
				if secret || flag.Name == "ssh-identity" || flag.Name == "ssh-known-hosts" {
					value = ""
				}
				a.Fields = append(a.Fields, operations.Field{Name: flag.Name, Label: flag.Usage, Type: flag.Value.Type(), Options: fieldOptions(flag.Name), Default: value, Required: required, Secret: secret, Advanced: !required && flag.Name != "ssh-user" && flag.Name != "ssh-identity" && flag.Name != "ssh-port" && flag.Name != "expiry" && flag.Name != "quota-bytes" && flag.Name != "monthly-gb" && flag.Name != "date" && flag.Name != "confirm-traffic" && flag.Name != "engine" && flag.Name != "profile"})
				if flag.Name == "format" && (id == createSubscription || id == "user.subscription.issue") {
					field := &a.Fields[len(a.Fields)-1]
					field.Options = []string{"code", "link"}
					field.Advanced = false
				}
				if id == newLinkAction && flag.Name == "address" {
					field := &a.Fields[len(a.Fields)-1]
					field.Options, field.Advanced = []string{addressKeep, addressNew}, false
				}
				if id == newLinkAction && flag.Name == "lang" {
					a.Fields[len(a.Fields)-1].Options = subscription.Languages()
				}
				if id == "server.subscription" && flag.Name == "publish" {
					a.Fields[len(a.Fields)-1].Advanced = false
				}
			})
			for _, arg := range strings.Fields(cmd.Use)[1:] {
				if strings.HasPrefix(arg, "<") {
					name := strings.Trim(arg, "<>")
					a.Arguments = append(a.Arguments, operations.Field{Name: name, Label: name, Type: "string", Options: fieldOptions(name), Required: true})
				}
			}
			result = append(result, a)
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(root)
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func fieldOptions(name string) []string {
	if name == "on|off" {
		return []string{"on", "off"}
	}
	if name != "profile" {
		return nil
	}
	var out []string
	for _, profile := range model.SupportedTransportProfiles() {
		out = append(out, profile.Name)
	}
	return out
}
