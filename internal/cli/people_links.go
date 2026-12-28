package cli

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"xraykeeper/internal/model"
	"xraykeeper/internal/roster"
	"xraykeeper/internal/store/local"
)

// linkFiles is where the links of several people go: a text file for each person, and a QR code for each
// of the links when wanted. The files give access, so only the operator can read them.
type linkFiles struct {
	dir string
	qr  bool
}

func (l *linkFiles) register(cmd *cobra.Command, dirFlag string) {
	cmd.Flags().StringVar(&l.dir, dirFlag, "", "Write the connection links into this folder, one file for each user")
	cmd.Flags().BoolVar(&l.qr, "qr", false, "Write a PNG QR code for each link too")
	markFlag(cmd, dirFlag, terminalFlag)
	markFlag(cmd, "qr", terminalFlag)
}

// prepare makes the folder, or checks that nobody else can read one that is there.
func (l linkFiles) prepare() error {
	if l.dir == "" {
		return nil
	}
	info, err := os.Stat(l.dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.MkdirAll(l.dir, 0o700)
	case err != nil:
		return err
	case !info.IsDir():
		return fmt.Errorf("%s is not a folder", l.dir)
	case runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("other people of this computer can open the folder %s; name a new folder, or run `chmod 700` on it", l.dir)
	}
	return nil
}

// write writes the links of the people and says what it left out.
func (l linkFiles) write(a *App, people []string) error {
	servers, err := a.linkServers()
	if err != nil {
		return err
	}
	rows := make([]map[string]*model.User, len(servers))
	for i, srv := range servers {
		if rows[i], err = a.usersByName(srv.ID); err != nil {
			return err
		}
		a.noteInterrupted(srv)
	}
	taken := map[string]bool{}
	files := []linkFile{}
	var without []string
	for _, name := range people {
		file := uniqueFile(taken, fileName(name))
		var text strings.Builder
		for i, srv := range servers {
			u := rows[i][name]
			if u == nil || !effectiveUserEnabled(*u) {
				continue
			}
			link, err := buildUserProfileLink(srv, *u, "")
			if err != nil {
				return fmt.Errorf("user %s on %s: %w", name, srv.Name, err)
			}
			fmt.Fprintln(&text, link)
			if l.qr {
				if err := writePrivate(l.dir, uniqueFile(taken, file+"-"+fileName(srv.Name))+".png", func(path string) error { return writeQRCodePNG(link, path) }); err != nil {
					return err
				}
			}
		}
		if text.Len() == 0 {
			without = append(without, name)
			continue
		}
		if err := writePrivate(l.dir, file+".txt", func(path string) error { return os.WriteFile(path, []byte(text.String()), 0o600) }); err != nil {
			return err
		}
		files = append(files, linkFile{name, file + ".txt"})
	}
	if a.show(map[string]any{"folder": l.dir, "files": files, "without_access": append([]string{}, without...)}) {
		return nil
	}
	fmt.Fprintf(a.output(), "links of %s are in %s; each file gives access, so send it only to its owner\n", counted(len(files), "user"), l.dir)
	if len(without) > 0 {
		fmt.Fprintf(a.output(), "no links, because these users have no access now: %s\n", nameList(without, len(without)))
	}
	return nil
}

// linkServers returns the servers in use that people connect to: of an HA pool only the entry.
func (a *App) linkServers() ([]model.Server, error) {
	servers, err := a.listEnabledServers()
	if err != nil {
		return nil, err
	}
	links, err := a.store.PoolLinks(a.ctx)
	if err != nil {
		return nil, err
	}
	all := slices.Clone(servers)
	return slices.DeleteFunc(servers, func(srv model.Server) bool {
		return slices.ContainsFunc(links, func(link model.PoolLink) bool {
			return link.Backend == srv.ID && slices.ContainsFunc(all, func(s model.Server) bool { return s.ID == link.Entry })
		})
	}), nil
}

// linkFile is a file with the links of one person.
type linkFile struct {
	Username string `json:"username"`
	File     string `json:"file"`
}

// writePrivate replaces a file in one step, so a link that is there leads nowhere else.
func writePrivate(dir, name string, write func(path string) error) error {
	f, err := os.CreateTemp(dir, ".links-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := f.Close(); err != nil {
		return err
	}
	if err := write(f.Name()); err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, name))
}

// fileName keeps the characters of a name that every file system takes.
func fileName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-@+", r) {
			return r
		}
		return '_'
	}, name)
	if strings.HasPrefix(name, ".") {
		name = "_" + name[1:]
	}
	return name[:min(len(name), 100)]
}

// uniqueFile numbers a name that is there already; many file systems ignore letter case.
func uniqueFile(taken map[string]bool, name string) string {
	unique := name
	for n := 2; taken[strings.ToLower(unique)]; n++ {
		unique = fmt.Sprintf("%s-%d", name, n)
	}
	taken[strings.ToLower(unique)] = true
	return unique
}

// runSeveral runs the operation for several people that command stands for.
func (a *App) runSeveral(command, several *cobra.Command) error {
	var links linkFiles
	if flag := command.Flags().Lookup("links"); flag != nil {
		links.dir = flag.Value.String()
		links.qr, _ = command.Flags().GetBool("qr")
	}
	if !a.dryRun {
		if err := links.prepare(); err != nil {
			return err
		}
	}
	err := several.RunE(several, nil)
	if a.dryRun || links.dir == "" {
		return err
	}
	list, _ := several.Flags().GetString("people")
	rows, parseErr := roster.Parse(list)
	if parseErr != nil {
		return errors.Join(err, parseErr)
	}
	var names []string
	for _, row := range rows {
		names = append(names, row.Name())
	}
	store, openErr := local.OpenReadOnly(command.Context(), a.dataDir)
	if openErr != nil {
		return cmp.Or(err, openErr)
	}
	defer store.Close()
	reader := &App{ctx: command.Context(), dataDir: a.dataDir, store: store, writer: a.output(), result: a.result}
	defer func() {
		if a.result != nil && reader.sharedData != nil {
			a.sharedData = reader.sharedData
		}
	}()
	if err != nil {
		// A server can be down, but the change is saved, and its links are good.
		if known, e := reader.canonicalGlobalUsers(); e != nil || slices.ContainsFunc(names, func(name string) bool { _, ok := known[name]; return !ok }) {
			return err
		}
	}
	return errors.Join(err, links.write(reader, names))
}

// newUserLinksCmd builds `user links`, which writes the links of several users into a folder.
func (a *App) newUserLinksCmd() *cobra.Command {
	var links linkFiles
	var file, group string
	cmd := &cobra.Command{
		Use:   "links [name...]",
		Short: "Write the connection links of several users into a folder",
		RunE: func(cmd *cobra.Command, args []string) error {
			if links.dir == "" {
				return usagef("--out is required")
			}
			rows := roster.Rows(args)
			if file != "" {
				text, err := readPeople(cmd, file)
				if err != nil {
					return err
				}
				listed, err := roster.Parse(text)
				if err != nil {
					return fmt.Errorf("%s: %w", file, err)
				}
				rows = append(rows, listed...)
			}
			list := peopleFlags{many: true, list: roster.Encode(rows), group: group}
			people, err := list.people(a)
			if err != nil {
				return err
			}
			known, err := a.canonicalGlobalUsers()
			if err != nil {
				return err
			}
			found := &roster.Problems{}
			names := make([]string, len(people))
			for i, p := range people {
				names[i] = p.username
				if _, ok := known[p.username]; !ok {
					found.Add(p.row, fmt.Errorf("user %s does not exist", p.username))
				}
			}
			if err := found.Err(); err != nil {
				return err
			}
			if err := links.prepare(); err != nil {
				return err
			}
			return links.write(a, names)
		},
	}
	links.register(cmd, "out")
	cmd.Flags().StringVar(&file, "file", "", "Read the users from a CSV file; - reads the standard input")
	cmd.Flags().StringVar(&group, "group", "", "Users of these groups, separated by commas")
	return cmd
}
