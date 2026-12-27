package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"xraykeeper/internal/deploy"
	"xraykeeper/internal/model"
)

// newServerFreeSpaceCmd builds the `server free-space` command. An update does the same at its end; this
// is for a disk that is too full for the next update or for a backup, so it makes no backup itself.
func (a *App) newServerFreeSpaceCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "free-space <server>",
		Short: "Remove images of earlier versions from a server",
		Long: `Remove the container images of earlier XrayKeeper versions from a server.

The images of the running version and of the version before it stay, so a return to
it needs no download. Images, containers and volumes of other programs stay too.
--dry-run shows the images and removes nothing.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			srv, err := a.store.GetServerByName(a.ctx, args[0])
			if err != nil {
				return err
			}
			images, err := a.oldImages(*srv, !a.dryRun)
			if err != nil {
				return err
			}
			if a.show(imageList(srv.Name, images, !a.dryRun)) {
				return nil
			}
			action := "removed"
			if a.dryRun {
				action = "would remove"
			}
			fmt.Fprintf(a.output(), "%s: %s %s\n", srv.Name, action, oldImagesText(images))
			for _, image := range images {
				fmt.Fprintf(a.output(), "  %s\n", image.Name)
			}
			return nil
		},
	}
}

func (a *App) oldImages(srv model.Server, remove bool) ([]deploy.OldImage, error) {
	if remove {
		lease, release, err := a.lockServer(srv)
		if err != nil {
			return nil, err
		}
		defer release()
		defer a.useContext(lease)()
	}
	runner := a.newRunner("server.free-space")
	runner.DryRun = a.offlineSSH // looking changes nothing, so a dry run looks too
	res, err := a.execRemote(runner, sshFromServer(srv), 2*time.Minute, deploy.OldImagesCommand(remove))
	if err != nil {
		return nil, fmt.Errorf("look for old images on %s: %w", srv.Name, err)
	}
	return deploy.ParseOldImages(res.Stdout), nil
}

// removeOldImages ends an update or a deploy that passed its checks. The server works, so a problem here
// is only named.
func (a *App) removeOldImages(srv model.Server) {
	images, err := a.oldImages(srv, true)
	switch {
	case err != nil:
		a.warn(srv.Name, "warning: old images were not removed: %v; try `xraykeeper server free-space %s`", err, srv.Name)
	case len(images) > 0:
		a.say(srv.Name, "removed %s", oldImagesText(images))
	}
}

func oldImagesText(images []deploy.OldImage) string {
	var bytes int64
	for _, image := range images {
		bytes += image.Bytes
	}
	switch len(images) {
	case 0:
		return "no old images"
	case 1:
		return "1 old image of about " + formatTrafficBytes(bytes)
	}
	return fmt.Sprintf("%d old images of about %s", len(images), formatTrafficBytes(bytes))
}
