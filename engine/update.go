package main

// Self update: fetch, rebuild, reinstall — one command, no release hunting.
// Works from a git checkout (the normal case) and tells the caller exactly what
// happened when it cannot (binary dropped in by hand, go missing, no network).

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func printVersion() {
	commit := "unknown"
	if root, err := repoRoot(); err == nil {
		if out, err := exec.Command("git", "-C", root, "rev-parse", "--short", "HEAD").Output(); err == nil {
			commit = strings.TrimSpace(string(out))
		}
	}
	fmt.Printf("wp-cobacoba %s  build %s  %s/%s  commit %s\n",
		Version, BuildTag, runtime.GOOS, runtime.GOARCH, commit)
	if exe, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(exe); err == nil {
			exe = r
		}
		fmt.Printf("binary: %s\n", exe)
	}
	fmt.Printf("modules: %d  (menu: run without arguments)\n", len(VulnerablePlugins))
}

// repoRoot walks up from the running binary looking for the engine directory.
func repoRoot() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	dir := filepath.Dir(exe)
	for i := 0; i < 5; i++ {
		if _, err := os.Stat(filepath.Join(dir, "engine", "go.mod")); err == nil {
			return dir, nil
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", fmt.Errorf("not a git checkout")
}

func have(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

func selfUpdate() {
	fmt.Printf("wp-cobacoba %s → checking for updates\n", Version)

	root, err := repoRoot()
	if err != nil {
		fmt.Println("  this binary is not inside a git checkout, so there is nothing to pull.")
		fmt.Println("  reinstall instead:")
		fmt.Println("    git clone https://github.com/LuciaXCT/wp-cobacoba && cd wp-cobacoba && bash install.sh")
		os.Exit(1)
	}
	fmt.Printf("  repo: %s\n", root)

	if !have("git") {
		fmt.Println("  git not found — install git to use --update")
		os.Exit(1)
	}
	if !have("go") {
		fmt.Println("  go toolchain not found — install go to rebuild (pkg install golang / apt install golang-go)")
		os.Exit(1)
	}

	run := func(dir string, env []string, name string, args ...string) bool {
		c := exec.Command(name, args...)
		c.Dir = dir
		c.Env = append(os.Environ(), env...)
		c.Stdout = os.Stdout
		c.Stderr = os.Stderr
		return c.Run() == nil
	}

	fmt.Println("  fetching…")
	if !run(root, nil, "git", "pull", "--ff-only") {
		fmt.Println("  git pull failed (local changes or no remote) — nothing changed")
		os.Exit(1)
	}

	target := filepath.Join(root, "bin", "wp-cobacoba")
	os.MkdirAll(filepath.Dir(target), 0o755)
	tag := BuildTag
	ver := Version
	if b, err := os.ReadFile(filepath.Join(root, "VERSION")); err == nil {
		ver = strings.TrimSpace(string(b))
	}
	if b, err := exec.Command("date", "+%m-%d_%H:%M").Output(); err == nil {
		tag = strings.TrimSpace(string(b))
	}

	fmt.Println("  building…")
	ok := run(filepath.Join(root, "engine"), []string{"GOFLAGS=-trimpath"},
		"go", "build", "-trimpath",
		"-ldflags", fmt.Sprintf("-s -w -X main.BuildTag=%s -X main.Version=%s", tag, ver),
		"-o", target, ".")

	if !ok {
		// on an update the running binary cannot be overwritten on windows, and a
		// hardened install dir may refuse the write; say which one failed
		fmt.Println("  build failed — binary left untouched")
		os.Exit(1)
	}

	self, _ := os.Executable()
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	if self != target {
		if err := copyFile(target, self); err != nil {
			fmt.Printf("  built %s but could not replace %s: %v\n", target, self, err)
			fmt.Printf("  install it yourself: install -m0755 %s %s\n", target, self)
			os.Exit(1)
		}
		os.Chmod(self, 0o755)
	}

	fmt.Printf("  updated → %s %s\n", ver, tag)
	fmt.Println("  rerun to use it.")
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	tmp := dst + ".new"
	if err := os.WriteFile(tmp, b, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
