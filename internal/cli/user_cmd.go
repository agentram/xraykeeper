package cli

import "github.com/spf13/cobra"

// userCmd builds the `user` command group for managing users.
func (a *App) userCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "user", Short: "Manage users"}
	cmd.AddCommand(
		a.newUserAddCmd(false),
		a.newUserRemoveCmd(false),
		a.newUserEnableCmd(),
		a.newUserDisableCmd(),
		a.newUserExpirySetCmd(false),
		a.newUserExpiryClearCmd(false),
		a.newUserNewLinkCmd(),
		a.newUserManyCmd(),
		a.newUserReconcileCmd(),
		a.newUserListCmd(),
		a.newUserShowCmd(),
		a.newUserTopCmd(),
		a.newUserDiagnoseCmd(),
		a.newUserDebugCmd(),
		a.newUserQuotaSetCmd(false),
		a.newUserQuotaPeriodCmd(false),
		a.newUserExtendCmd(),
		a.newUserQuotaResetCmd(),
		a.newUserLinkCmd(),
		a.newUserLinksCmd(),
		a.newUserQRCmd(),
		a.newUserExportCmd(),
		a.newUserProbeCmd(),
		a.newUserSubscriptionCmd(),
		a.newUserInviteCmd(),
		a.newUserPlanCmd(),
	)
	return cmd
}
