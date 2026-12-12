<div align="center">
  <img src="assets/banner.svg" alt="wp-cobacoba" width="100%"/>
</div>

# WP-CobaCoba

WordPress credential checker + CVE exploit suite in one static Go binary.
No python, no pip, no node, no build step at runtime — a single file that runs on
linux, proot, termux and wsl, checks ~55 targets/second, and writes results as it
goes so a 150k list survives a crash, a ctrl-c or a dropped ssh session.

```
  ██╗    ██╗██████╗       ██████╗ ██████╗ ██████╗  █████╗     ██████╗ ██████╗ ██████╗  █████╗
  ██║    ██║██╔══██╗     ██╔════╝██╔═══██╗██╔══██╗██╔══██╗    ██╔════╝██╔═══██╗██╔══██╗██╔══██╗
  ██║ █╗ ██║██████╔╝     ██║     ██║   ██║██████╔╝███████║    ██║     ██║   ██║██████╔╝███████║
  ██║███╗██║██╔═══╝      ██║     ██║   ██║██╔══██╗██╔══██║    ██║     ██║   ██║██╔══██╗██╔══██║
  ╚███╔███╔╝██║          ╚██████╗╚██████╔╝██████╔╝██║  ██║    ╚██████╗╚██████╔╝██████╔╝██║  ██║
   ╚══╝╚══╝ ╚═╝           ╚═════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝     ╚═════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝
```

---

## 1. Clone repository

```bash
git clone https://github.com/LuciaXCT/wp-cobacoba
cd wp-cobacoba
```

## 2. Install

```bash
bash install.sh
```

It detects your package manager, builds the binary (go 1.21+), and installs it to
the first writable PATH directory: `$PREFIX/bin` on termux/proot, `/usr/local/bin`
if you have rights, otherwise `~/.local/bin`. It prints the `export PATH=...` line
if you need one.

Prefer to build it yourself?

```bash
cd engine && go build -ldflags="-s -w" -o ../bin/wp-cobacoba . && cd ..
./bin/wp-cobacoba
```

## 3. Verify payload files are present

```bash
ls assets/payloads
# y2k.php  deface.html  README.md
```

Both ship with the repository: `y2k.php` is the php shell (`POST c=<base64 cmd>`),
`deface.html` is the page a successful upload can serve. The exploiter can also
carry its own shell inline, so these are optional — nothing is downloaded at runtime.

## 4. Run the tool

```bash
wp-cobacoba
```

```
  ┌── menu ────────────────────────────────────────────────────┐
  │  1  mass check        — list file / paste block, full scan
  │  2  single target     — one url, optional user:pass
  │  3  vuln scan         — plugin/CVE probes only, no exploit
  │  4  exploit → tatsu   — CVE-2021-25094 pre-auth RCE
  │  5  exploit → wpa     — CVE-2024-27956 SQLi → admin
  │  6  exploit → ccx     — Negat1ve shell backdoor
  │  7  exploit → breeze  — gravatar sideload
  │  8  exploit → supsys  — CVE-2026-4257 SSTI
  │  9  shell upload      — needs working admin creds
  │ 10  exploit + check  — check list then fire on hits
  │ 11  shells only      — list taken shells, verify which still answer
  │ 12  cve-2026-1830    — quick playground upload
  │ 13  cve-2026-1405    — slider future upload
  │ 14  cve-2025-7441    — storychief webhook
  │ 15  cve-2026-85097   — bricksforge form submit
  │ 16  cve-2026-143966  — nik voice ticketing
  │ 17  find lists       — scan for .txt target lists, pick one
  │  0  exit
  └────────────────────────────────────────────────────────────┘
```

Every prompt remembers your last answer, so `1` → enter → enter → enter gets you
scanning the same list with the same settings. Menu `17` walks your home,
`Downloads`, `Desktop`, `/sdcard` and `/tmp` for `.txt` lists and lets you pick one
by number — no path typing.

---

## Modules

| # | module | CVE | auth | what it does |
|---|---|---|---|---|
| 4 | Tatsu Builder | CVE-2021-25094 | none | zip upload through `admin-ajax.php?action=add_custom_font` → php shell in `uploads/typehub/` |
| 5 | WP Automatic | CVE-2024-27956 | none | `csv.php` SQLi → insert admin → login → plugin editor write → shell |
| 6 | CCX backdoor | 0day | none | hardcoded Negat1ve-Shell uploader in plugin/theme dirs |
| 7 | Breeze Cache | misconfig | none | comment `srcset` sideload into `wp-content/cache/breeze-extra/gravatars/` |
| 8 | Contact Form Supsystic | CVE-2026-4257 | none | unsandboxed Twig via `cfsPreFill` → `exec` |
| 9 | authenticated upload | — | admin | `plugin-install.php` zip upload → activation shell |
| 12 | Quick Playground | CVE-2026-1830 | none | `wp-json/quickplayground/v1/upload_image` sync_code + `../` traversal |
| 13 | Slider Future | CVE-2026-1405 | none | `wp-json/slider-future/v1/upload-image` fetches a remote "image" (built-in `data:` shell works) |
| 14 | StoryChief | CVE-2025-7441 | none | `wp-json/storychief/webhook` unvalidated multipart upload |
| 15 | Bricksforge | CVE-2026-85097 | none | `wp-json/bricksforge/v1/form_submit` (+admin-ajax fallback), drops `login_admin_*.php` |
| 16 | Nik Voice Ticketing | CVE-2026-143966 | none | `wp-json/nikvotia/v1/submit` audio field accepts php |

Every module verifies by **running a command** through the shell and matching
`uid=`, never by trusting a 200 or a marker that could be a soft-404 page.

## Detection has to be strict or it lies

The first version of the plugin probes reported 1,189 "vulnerable" hosts out of
153k targets. Re-probing with strict rules (a readme must be a real readme with a
`Stable tag`, a css probe must be css, a php marker must confirm twice) left **37**.
Themes ship class names like `.tatsu`, `.breeze`, `.supsystic`, so a soft-404 page
"detected" three plugins at once. Detection now demands the shape of the real file,
which is why `vuln.txt` is short and `verified-vuln.txt` is honest.

## Output

Everything is in `out/`, appended and deduped, never truncated:

| file | content |
|---|---|
| `works.txt` | `url#user@pass` — every login confirmed by the checker |
| `vuln.txt` | `url<TAB>cve<TAB>plugin` and `shell_url<TAB>SHELL` |
| `verified-vuln.txt` | hosts that survived strict re-probing |
| `shells.txt` | shells that answered when menu 11 verified them |
| `checked.txt` | resume index — rerun the same list and it skips what is done |
| `run-full.log` | live log of the run |

## Update

```bash
wp-cobacoba -update
```
```
wp-cobacoba 1.0.0 → checking for updates
  repo: /home/luciaa/wp-cobacoba
  fetching…
Already up to date.
  building…
  updated → 1.0.0 12-12_17:29
```
It finds the checkout from the binary's own path, `git pull --ff-only`, rebuilds
with the current go toolchain and replaces itself. A binary dropped in by hand
with no repo gets told to reinstall instead of failing quietly.

## Prebuilt binaries

Every tag builds five tarballs on github actions — no go toolchain needed on the
device:

| asset | for |
|---|---|
| `wp-cobacoba-linux-amd64.tar.gz` | normal linux |
| `wp-cobacoba-linux-arm64.tar.gz` | **aarch64 proot / termux / arm server** |
| `wp-cobacoba-linux-armv7.tar.gz` | 32-bit arm phones |
| `wp-cobacoba-macos-amd64.tar.gz` | intel mac |
| `wp-cobacoba-macos-arm64.tar.gz` | apple silicon |

Each has a `.sha256` beside it, and the binary inside is static (CGO off).

```bash
curl -LO https://github.com/LuciaXCT/wp-cobacoba/releases/latest/download/wp-cobacoba-linux-arm64.tar.gz
sha256sum -c wp-cobacoba-linux-arm64.tar.gz.sha256
tar -xzf wp-cobacoba-linux-arm64.tar.gz
install -m0755 wp-cobacoba "$PREFIX/bin/wp-cobacoba"     # termux/proot
wp-cobacoba -version
```

Build all of them locally with `bash scripts/build-all.sh` → `dist/`.

## CLI (no menu)

```bash
wp-cobacoba -mode check   -f list.txt -c 200 -json > results.jsonl
wp-cobacoba -mode exploit -f list.txt -exploit tatsu -c 20 -cmd id
wp-cobacoba -mode check   -t "https://site.com/wp-login.php:user:pass"
wp-cobacoba -mode serve   -port 8787 -static .        # local web ui + api
wp-cobacoba -version                                   # version, arch, commit, module count
wp-cobacoba -update                                    # pull + rebuild + reinstall
```

## Speed

Same 100-target list, same hardware:

| | targets/s |
|---|---|
| this binary (concurrency 200) | **~57** |
| python serverless version | 2.1 |
| this binary, default 100 | ~30 |

A 153,864 line list finishes in about 45 minutes. Nothing is stuck in memory:
results stream to disk, so the jump to 200 threads costs bytecode, not ram.

## Test bed

`tests/php/` is a stateful vulnerable WordPress in one router file — real php,
real `wp_users` table for the sql injection, real files written and executed.

```bash
bash tests/php/bed.sh test     # 12 modules against the bed, pass/fail
bash tests/php/bed.sh start    # http://127.0.0.1:8900
bash tests/php/bed.sh state    # users, shells, deface flag
bash tests/php/bed.sh reset
```

```
PASS  CVE-2021-25094 tatsu              PASS  CVE-2026-1830 quick playground
PASS  CVE-2024-27956 wp automatic       PASS  CVE-2026-1405 slider future
PASS  CCX 0day backdoor                 PASS  CVE-2025-7441 storychief
PASS  breeze cache sideload             PASS  CVE-2026-85097 bricksforge
PASS  CVE-2026-4257 supsystic           PASS  CVE-2026-143966 nik voice
PASS  authenticated shell upload        pass=12 fail=0
```

## proot / termux notes

- installs to `$PREFIX/bin`, no root needed
- one static binary, no cgo, works on aarch64
- keep lists in `~/storage/downloads` and menu 17 finds them
- `pkg install golang` if you want to rebuild on device

## Legal

Built for testing systems you own or are authorised to test. The local php bed
exists so you never need a live target to prove a module works.

MIT — see [LICENSE](LICENSE).
