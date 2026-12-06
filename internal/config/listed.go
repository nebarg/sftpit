package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/nebarg/sftpit/internal/backend"
	"github.com/nebarg/sftpit/internal/sshfront"
)

// usersEnv is the environment variable that lists users, separated by
// spaces, as the atmoz/sftp image reads it.
const usersEnv = "SFTP_USERS"

// listedUser is a user given in the form the atmoz/sftp image takes,
// name[:password[:uid[:gid[:folder[,folder]...]]]], so that a setup
// written for that image declares its users to sftpit unchanged.
type listedUser struct {
	name, password string

	// source is where the user was given: a file, the command line or
	// SFTP_USERS.
	source string

	// uid and gid are the IDs given, or nil.
	uid, gid *int

	// folders are the folders to make for the user, as absolute SFTP
	// paths.
	folders []string
}

// parseListedUser parses one user. Its errors name the user but never
// repeat the entry, which holds a password.
func parseListedUser(entry string) (listedUser, error) {
	fields := strings.Split(entry, ":")
	if fields[0] == "" {
		return listedUser{}, errors.New("a user is given as name:password, optionally followed by :uid:gid:folders")
	}
	u := listedUser{name: fields[0]}
	if len(fields) > 1 {
		u.password = fields[1]
	}
	if strings.ContainsAny(u.name, "/\x00") || u.name == "." || u.name == ".." {
		return listedUser{}, fmt.Errorf("user %q: the name must be usable as a directory name under /home", u.name)
	}
	rest := fields[min(2, len(fields)):]
	if len(rest) > 0 && rest[0] == "e" {
		return listedUser{}, fmt.Errorf("user %s: an encrypted password can't be checked; give the password itself", u.name)
	}
	if len(rest) > 3 {
		return listedUser{}, fmt.Errorf("user %s: there is nothing to give after the folders", u.name)
	}
	var err error
	if len(rest) > 0 {
		if u.uid, err = parseID(u.name, "uid", rest[0]); err != nil {
			return listedUser{}, err
		}
	}
	if len(rest) > 1 {
		if u.gid, err = parseID(u.name, "gid", rest[1]); err != nil {
			return listedUser{}, err
		}
	}
	if len(rest) == 3 {
		for folder := range strings.SplitSeq(rest[2], ",") {
			if strings.ContainsRune(folder, 0) {
				return listedUser{}, fmt.Errorf("user %s: folder %q is not a path", u.name, folder)
			}
			if folder != "" {
				u.folders = append(u.folders, path.Join("/", folder))
			}
		}
	}
	return u, nil
}

// parseID parses id, the user's uid or gid as setting names it, or returns
// nil for "", which leaves it unset.
func parseID(user, setting, id string) (*int, error) {
	if id == "" {
		return nil, nil
	}
	if strings.Trim(id, "0123456789") != "" {
		return nil, fmt.Errorf("user %s: %s %q is not a number", user, setting, id)
	}
	n, err := strconv.ParseUint(id, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("user %s: %s %q is too large", user, setting, id)
	}
	return new(int(n)), nil
}

// listedUsers returns the users listed in file, one to a line, if it
// exists, then entries, then those of the SFTP_USERS variable, which is the
// order the atmoz/sftp image reads them in.
func listedUsers(file string, entries []string, lookupEnv func(string) (string, bool)) ([]listedUser, error) {
	var users []listedUser
	if file != "" {
		fromFile, err := readUsersFile(file)
		if err != nil {
			return nil, err
		}
		for i := range fromFile {
			fromFile[i].source = file
		}
		users = fromFile
	}
	for _, entry := range entries {
		u, err := parseListedUser(entry)
		if err != nil {
			return nil, err
		}
		u.source = "the command line"
		users = append(users, u)
	}
	listed, _ := lookupEnv(usersEnv)
	for entry := range strings.FieldsSeq(listed) {
		u, err := parseListedUser(entry)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", usersEnv, err)
		}
		u.source = usersEnv
		users = append(users, u)
	}
	return users, nil
}

// usersFile returns file, or legacy if file does not exist, which is how
// the atmoz/sftp image still reads users from where it once did.
func usersFile(file, legacy string) string {
	if _, err := os.Stat(file); legacy != "" && errors.Is(err, fs.ErrNotExist) {
		return legacy
	}
	return file
}

// readUsersFile reads the users in the file name, one to a line, skipping
// blank lines and those that begin with #. A file that does not exist lists
// none.
func readUsersFile(name string) ([]listedUser, error) {
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	var users []listedUser
	line := 0
	for entry := range strings.Lines(string(data)) {
		line++
		entry = strings.TrimSpace(entry)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		u, err := parseListedUser(entry)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", name, line, err)
		}
		users = append(users, u)
	}
	return users, nil
}

// usersGroup is the ID of the users group, which the atmoz/sftp image gives
// a user who has no gid, and every folder it makes for a user.
const usersGroup = 100

// The user IDs from which useradd picks one for a user who has no uid, in
// the atmoz/sftp image.
const (
	firstPickedUID = 1000
	lastPickedUID  = 60000
)

// listedOwners returns the owner of what each of listed creates, by name, as
// the atmoz/sftp image sets them up: the uid given, or else one more than
// the highest from 1000 to 60000 given or picked for an earlier user, or
// 1000, and the gid given, or else the users group.
func listedOwners(listed []listedUser) map[string]backend.Owner {
	owners := make(map[string]backend.Owner, len(listed))
	highest := firstPickedUID - 1
	for _, l := range listed {
		o := backend.Owner{UID: highest + 1, GID: usersGroup}
		if l.uid != nil {
			o.UID = *l.uid
		}
		if l.gid != nil {
			o.GID = *l.gid
		}
		if o.UID >= firstPickedUID && o.UID <= lastPickedUID {
			highest = max(highest, o.UID)
		}
		owners[l.name] = o
	}
	return owners
}

// withoutRepeats returns listed without the users whose name users or an
// earlier entry of listed has, with a warning for each, since the
// atmoz/sftp image keeps the first user of a name.
func withoutRepeats(users []sshfront.User, listed []listedUser) ([]listedUser, []string) {
	names := make(map[string]bool, len(users)+len(listed))
	for _, u := range users {
		names[u.Name] = true
	}
	var kept []listedUser
	var warnings []string
	for _, l := range listed {
		if names[l.name] {
			warnings = append(warnings, fmt.Sprintf("user %s is given more than once, so only the first is used", l.name))
			continue
		}
		names[l.name] = true
		kept = append(kept, l)
	}
	return kept, warnings
}

// withListed adds each of listed to cfg's users, confined to a home of its
// own at homes/<name> and starting at its /, and to cfg's folders the
// folders to make for them, inside those homes. A user with an owner in
// cfg.Owners has its folders given to its uid and the users group, as the
// atmoz/sftp image does. Each user's keys are those in the files in
// keysDir/<name>/.ssh/keys, unless keysDir is "". It refuses a user who has
// neither a password nor a key.
func withListed(cfg *Config, listed []listedUser, keysDir, homes string) error {
	for _, l := range listed {
		var keys []ssh.PublicKey
		if keysDir != "" {
			var warnings []string
			var err error
			if keys, warnings, err = readMountedKeys(keysDir, l.name); err != nil {
				return fmt.Errorf("user %s: %w", l.name, err)
			}
			for _, w := range warnings {
				cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("user %s: %s", l.name, w))
			}
		}
		if l.password == "" && len(keys) == 0 {
			if keysDir == "" {
				return fmt.Errorf("user %s: a password is required", l.name)
			}
			return fmt.Errorf("user %s: give a password, or mount a public key file in %s", l.name, mountedKeysDir(keysDir, l.name))
		}
		root := path.Join(homes, l.name)
		if cfg.Upstream != nil {
			if len(l.folders) > 0 {
				return fmt.Errorf("user %s: folders %s", l.name, withUpstream)
			}
			root = ""
		}
		cfg.Users = append(cfg.Users, sshfront.User{Name: l.name, Password: l.password, AuthorizedKeys: keys, Home: "/", Root: root})
		for _, folder := range l.folders {
			f := Folder{Path: path.Join(root, folder)}
			if o, ok := cfg.Owners[l.name]; ok {
				f.Owner = &backend.Owner{UID: o.UID, GID: usersGroup}
			}
			cfg.Folders = append(cfg.Folders, f)
		}
	}
	return nil
}

// mountedKeysDir returns the directory in which the atmoz/sftp image looks
// for the keys of the user called name, under the home directory dir.
func mountedKeysDir(dir, name string) string {
	return filepath.Join(dir, name, ".ssh", "keys")
}

// readMountedKeys returns the keys in the files of the user's keys
// directory, in the order of their names, skipping hidden files, as the
// atmoz/sftp image does. Where that image would leave OpenSSH to ignore
// what is not a key and to apply key options, it returns warnings instead,
// since sftpit applies no options. A directory that does not exist holds
// no keys.
func readMountedKeys(dir, name string) ([]ssh.PublicKey, []string, error) {
	keysDir := mountedKeysDir(dir, name)
	entries, err := os.ReadDir(keysDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("config: %w", err)
	}
	var keys []ssh.PublicKey
	var warnings []string
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		file := filepath.Join(keysDir, e.Name())
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, nil, fmt.Errorf("config: %w", err)
		}
		fileKeys, fileWarnings := lenientKeys(file, authorizedKeyLines(data))
		keys = append(keys, fileKeys...)
		warnings = append(warnings, fileWarnings...)
	}
	return keys, warnings, nil
}

// lenientKeys returns the keys of lines, read from file, with a warning for
// each key that has options and one for the lines that are not keys: for
// the whole file if it holds no key, as a private key would, or else for
// each line.
func lenientKeys(file string, lines []authorizedKeyLine) ([]ssh.PublicKey, []string) {
	var keys []ssh.PublicKey
	var warnings, notKeys []string
	for _, l := range lines {
		if l.err != nil {
			notKeys = append(notKeys, fmt.Sprintf("%s:%d is not a public key, so it is skipped", file, l.number))
			continue
		}
		if len(l.options) > 0 {
			warnings = append(warnings, fmt.Sprintf("%s:%d: the key's options %s are not applied", file, l.number, optionNames(l.options)))
		}
		keys = append(keys, l.key)
	}
	if len(keys) == 0 && len(notKeys) > 0 {
		return nil, []string{file + " holds no public key, so it is skipped"}
	}
	return keys, append(warnings, notKeys...)
}

// optionNames returns the names of key options, without their values,
// which can hold secrets, separated by commas.
func optionNames(options []string) string {
	names := make([]string, len(options))
	for i, o := range options {
		names[i], _, _ = strings.Cut(o, "=")
	}
	return strings.Join(names, ", ")
}
