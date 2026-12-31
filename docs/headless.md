# Headless Ember

`emberd` runs Ember on a server with no screen. It shares and downloads like
the desktop app and is driven from a web browser, as aMule's `amuled` is with
`amuleweb`.

**Status:** built from the same code as the desktop app, for Linux on x86-64
and ARM64, and released with it from 1.8.0: a tarball and a `.deb` for each,
and a Docker image for both. CI checks, lints and tests it on every push.

**For users:** the website's [emberd page](emberd.html)
(emberp2p.org/emberd.html) covers installing, setting up and using it. A
change here that a user would notice belongs there too.

## What the user gets

- **One program**, `emberd`. It needs no display, GTK or WebKit, runs as a
  systemd service or in a Docker container, keeps running when nobody is logged
  in, and stops cleanly when the service is stopped.
- **The same networks and features** as the desktop app: eD2K servers, KAD, the
  Ember network, search and the spam filter, downloads and uploads, the library
  and hashing, friends and chat, rooms and private messages, feeds, the IP
  filter, statistics, the Connection Doctor and *Connect through*.
- **The same pages in a web browser,** behind a sign-in. Controls that mean
  nothing on a server are hidden; the few that need another form have one
  (see [Features by build](#features-by-build)).
- **Finished files are saved to the browser's computer** (*Save to this
  computer*), and audio and video play in the page.
- **Backups** download to the browser's computer and restore from a file sent
  from it, so a desktop Ember moves onto a server with its identity, friends
  and rooms.
- **A config file** for what the desktop app asks for with native dialogs: the
  download folder, the shared folders, and where the web interface listens.

The desktop app gives up nothing, and is built from the same code.

## Installing and running

Each release carries `emberd_<version>_amd64.deb` and `_arm64.deb`,
`emberd-<version>-linux-x86_64.tar.gz` and `-aarch64.tar.gz`, and
`emberd-<version>-SHA256SUMS`. They need glibc 2.35 or later (Ubuntu 22.04,
Debian 12, and anything newer) and the system's CA certificates, and no other
library.

They carry no signature of Ember's own: the updater's key is for what the
desktop app installs by itself. The list shows that a download arrived whole,
not who made it. `release.yml`'s `attest-emberd` has GitHub sign a record of
where each was built, which `gh attestation verify FILE --repo
untaimed18/Ember-P2P` checks. Below, put the version you downloaded in place of
`VERSION`.

### With the .deb (Debian, Ubuntu)

```sh
sudo apt install ./emberd_VERSION_amd64.deb
sudo nano /etc/emberd/emberd.toml       # the folders, and where it listens
sudo install -d -o emberd -g emberd /srv/emberd/downloads   # the download folder, if you named one
sudo systemctl enable --now emberd
journalctl -u emberd                    # the setup code for the first visit
```

The package makes the `emberd` user, installs the systemd unit and
`/usr/bin/emberd`, and does not start the service, so the folders can be set
before Ember joins any network. An upgrade restarts it if it was running.
Removing the package stops it; purging it leaves Ember's data, identity and
downloads in `/var/lib/emberd`.

### With systemd, from the tarball

Unpack the tarball to `/opt/emberd`, so that `/opt/emberd/emberd` sits beside
`web/` and `resources/`. Then:

```sh
sudo useradd --system --user-group --home-dir /var/lib/emberd --shell /usr/sbin/nologin emberd
sudo ln -s /opt/emberd/emberd /usr/local/bin/emberd
sudo install -Dm644 /opt/emberd/emberd.service /etc/systemd/system/emberd.service
sudo install -Dm644 /opt/emberd/emberd.toml /etc/emberd/emberd.toml
sudo nano /etc/emberd/emberd.toml       # the folders, and where it listens
sudo install -d -o emberd -g emberd /srv/emberd/downloads   # the download folder, if you named one
sudo systemctl daemon-reload
sudo systemctl enable --now emberd
journalctl -u emberd
```

Either way, Ember keeps its data in `/var/lib/emberd/data`. Unless the config
names a download folder, downloads go to `/var/lib/emberd/Downloads/Ember`.

### With Docker

```sh
docker run -d --name emberd --restart unless-stopped --stop-timeout 60 \
  --log-opt max-size=10m --log-opt max-file=3 \
  -p 4711:4711 -p 4662:4662/tcp -p 4662:4662/udp -p 4672:4672/udp \
  -v emberd-data:/data -v /srv/downloads:/downloads ghcr.io/untaimed18/emberd
docker logs emberd
```

The image is for x86-64 and ARM64 alike, tagged with each version, its
`major.minor`, and `latest`. The data volume is `/data` and downloads go to
`/downloads`. Always mount both: without `-v`, Docker gives each a nameless
volume that the next `docker run` does not reuse, so the password, partial
downloads and approved folders seem to vanish after an update. Downloads mounted
from the host must be writable by uid 1000 (`sudo chown -R 1000:1000
/srv/downloads`), or run the container as the folder's owner with `--user`. The
data volume then has to belong to that user too: once, with the container
stopped, `docker run --rm --user 0 --volumes-from emberd --entrypoint chown
ghcr.io/untaimed18/emberd -R 1001:1001 /data`. `PUID` and `PGID` do nothing.
`--stop-timeout 60` gives Ember time to save on `docker stop`, where Docker's
default ten seconds can cut it off; in Compose that is `stop_grace_period: 60s`.
The two `--log-opt` keep Docker's own copy of the log to 30 MB, where it would
otherwise grow for as long as the container exists.
If you set `EMBERD_LISTEN`, give it an address as well as the port
(`0.0.0.0:8080`): a bare port listens only inside the container. To share a
folder, mount it and name it:
`-v /srv/music:/shared/music:ro -e EMBERD_SHARED_DIRS=/shared/music`. To build
the image from source instead:
`docker build -f packaging/emberd/Dockerfile -t emberd .`

### The first visit

On its first start `emberd` writes a setup code to its log, and to
`emberd-setup-code` in its data folder:

```text
No password is set for the web interface yet. Open http://localhost:4711
and enter this setup code to choose one: 2BLD-WZ8J
```

Open the address, enter the code and choose a password. The code proves the
person choosing it can read the server's log, so nobody else on the network
can claim a fresh install first. Case and the dash do not matter.

To set the password from a shell instead, stop `emberd` and run
`emberd passwd` as the user it runs as (or `emberd passwd --stdin` to read it
from a pipe):

```sh
sudo systemctl stop emberd
sudo -u emberd emberd passwd
sudo systemctl start emberd
# in Docker, with the container's own --user if it has one:
docker stop emberd
docker run --rm -it --volumes-from emberd ghcr.io/untaimed18/emberd passwd
docker start emberd
```

### From a shell

`emberd ctl` manages downloads and searches from a shell or a script:

```text
emberd ctl status                    Connections, speeds and downloads
emberd ctl list                      Downloads, each with its id
emberd ctl add LINK...               Download ed2k:// links (or read them from standard input)
emberd ctl pause|resume|stop ID...|all
emberd ctl cancel ID...              Cancel them and delete what arrived
emberd ctl search [--type TYPE] [--method METHOD] [--limit N] WORDS...
emberd ctl allow-host NAME           Open the web interface by this public name too
emberd ctl health                    Whether emberd runs and its network has not stopped
```

An ID is the one `list` shows, or the start of it, or the start of the file's
eD2K hash. `--json` prints what `emberd` answered. Run it as the `emberd` user
(`sudo -u emberd emberd ctl status`), or as a member of its group
(`sudo usermod -aG emberd $USER`, then log in again); in Docker,
`docker exec emberd /opt/emberd/emberd ctl status`.

### Reaching it from another computer

By default the web interface listens on `127.0.0.1:4711`, so only the device emberd runs on can reach it.
To use it from elsewhere, set `listen = "0.0.0.0:4711"` and either:

- give it a certificate and key (`tls_cert`, `tls_key`) to serve HTTPS, or
- put it behind a reverse proxy that serves HTTPS, listening on loopback. The
  proxy must pass the host the browser asked for, port included, as `Host` or
  `X-Forwarded-Host` (nginx: `proxy_set_header Host $http_host;`, not `$host`,
  which drops the port; Apache: `ProxyPreserveHost On`), and forward WebSocket
  upgrades for `/api/events`: emberd checks a request's `Origin` against it.
  `X-Forwarded-Proto: https` from the proxy makes the session cookie `Secure`,
  and nginx needs `client_max_body_size 0;` or its 1 MB default refuses
  backups to restore and files to send.

`emberd` answers only to public names it knows, so a website cannot point a name
of its own at your server and have its page treated as emberd's (DNS
rebinding). It learns them: sign in by your proxy's domain and that name is
remembered. Until the first sign-in every name is answered; after it, one that
nobody signed in has used gets a page saying how to allow it. So if you signed
in by an IP address first and set up the domain later, allow the domain once:

```sh
sudo -u emberd emberd ctl allow-host ember.example.com
# in Docker:
docker exec emberd /opt/emberd/emberd ctl allow-host ember.example.com
```

or list every public name you use in `web.hosts`
(`EMBERD_HOSTS=ember.example.com`, several separated by commas) and restart.
With `web.hosts` set nothing is learned: the list is all there is. Addresses,
names without a dot (`nas`, a Docker service) and names ending in `.localhost`,
`.local`, `.lan`, `.home`, `.home.arpa`, `.internal` or `.localdomain` always
work and need no listing.

Over plain HTTP from another computer it still works, and says so: the log
warns at every start and the sign-in page shows that the password would travel
unencrypted. The Docker image listens on every address, so that the port can be
published at all.

## Configuration

Every key is optional. An environment variable wins over the file, so a
container needs no file at all. `packaging/emberd/emberd.toml` has the main ones
with comments. It stays as it was in 1.9.2, byte for byte, with newer keys in the
table alone: a package that changes it has every update ask whoever edited
theirs which one to keep, one key away from losing it. A test holds it to that.

| Key | Variable | Default |
|---|---|---|
| (the file itself) | `EMBERD_CONFIG` | `/etc/emberd/emberd.toml` if it exists |
| `data_dir` | `EMBER_DATA_DIR` | the desktop app's data folder for the user |
| `key_file` | `EMBERD_KEY_FILE` | `<data_dir>/emberd-secret.key` |
| `resource_dir` | `EMBERD_RESOURCE_DIR` | beside the program if `web/` is there, else `/usr/share/emberd` |
| `check_for_updates` | `EMBERD_CHECK_FOR_UPDATES` | `true`: asks GitHub soon after the start and then once a day for a new version, and only says so. Release sharing, if turned on, asks hourly whatever this says |
| `web.root` | `EMBERD_WEB_ROOT` | `<resource_dir>/web` |
| `web.listen` | `EMBERD_LISTEN` | `127.0.0.1:4711` (a bare port means 127.0.0.1) |
| `web.tls_cert`, `web.tls_key` | `EMBERD_TLS_CERT`, `EMBERD_TLS_KEY` | none: plain HTTP |
| `web.hosts` | `EMBERD_HOSTS` | unset: learned from sign-ins; `[]` in the file allows only addresses and local names |
| `folders.download` | `EMBERD_DOWNLOAD_DIR` | Ember's default in the home folder |
| `folders.shared` | `EMBERD_SHARED_DIRS` | none |
| `folders.browse_under` | `EMBERD_BROWSE_UNDER` | none |
| `folders.allow_delete` | `EMBERD_ALLOW_DELETE` | `false`: the web interface deletes only files in the download folder |

The systemd unit names its data folder in `EMBERD_UNIT_DATA_DIR`, used when the
config names none. Up to 1.9.4 it set `EMBER_DATA_DIR`, which wins over the
file, so another `data_dir` there did nothing. While the unit's folder holds
Ember's identity and the config's does not, the unit's stays in use, and the
journal says so: taking up an empty folder would start Ember as someone new.
It stays in use with an identity in both, too, so a copy made before 1.9.5 and
never used does not take Ember back to that day: move the data, do not copy it.

To move the data folder: check that the installed unit is the one from 1.9.5 or
later (`systemctl cat emberd` names `EMBERD_UNIT_DATA_DIR`), then

```sh
sudo systemctl stop emberd
sudo install -d -o emberd -g emberd -m 700 /srv/ember
sudo find /var/lib/emberd/data -mindepth 1 -maxdepth 1 -exec mv -t /srv/ember {} +
```

set `data_dir = "/srv/ember"`, and `key_file` too if it names a file in the old
folder, and start `emberd`.
If the new folder is on a drive of its own, have systemd wait for it, or Ember
starts as someone new whenever the drive is late: `sudo systemctl edit emberd`,
then `[Unit]` and `RequiresMountsFor=/srv/ember`.

The folder variables take a list separated by `:`, and `EMBERD_HOSTS` one
separated by commas. Unknown keys are refused, so
a typing mistake stops `emberd` rather than being ignored.

**Folders** have to be full paths, outside the data folder, and outside system
and private folders: no folder on the way to one may be named `etc`, `usr`,
`var`, `tmp`, `temp`, `AppData`, `.ssh`, `.config` and the like, except the
folders leading to the home folder. These are the desktop app's own rules for
the download and shared folders, checked at startup so a folder they refuse
stops `emberd` with its name, instead of Ember resetting its settings once it
runs. This is why the systemd unit sets the service's home to its state
folder: the default download folder is then under it.

Everything else is in `config.json` as on the desktop, and set in the web
interface's Settings. The section *This server* shows what the config file set
and where `emberd` keeps its data.

## How it works

### One crate, two builds

`src-tauri` builds both programs. The Cargo feature `desktop` (the default)
builds the app with Tauri; `--no-default-features --features server` builds
`emberd` with no Tauri in its dependency tree at all, so a desktop call slipping
into shared code fails to build there.

- **`crate::host`** is what the code talks to instead of Tauri. On the desktop
  it re-exports Tauri's `AppHandle`, `State`, `Manager`, `Emitter` and friends.
  On the server (`host/server.rs`) it supplies types of the same names: events
  go to a `tokio::sync::broadcast` channel the web pages subscribe to, state is
  kept by type, and `exit` asks `emberd` to stop or restart.
- **Confirmations** that the desktop asks in a native dialog
  (`host::confirm`) are asked of every open page as an `ember:confirm` event,
  answered with `answer_confirm`; a page that opens or reloads meanwhile asks
  `pending_confirms` for the ones still waiting. No page open, or no answer in
  five minutes, is *no*. A question whose answer opens a web address carries
  it, so the page opens the tab as the button is clicked, the only time a
  browser allows it.
- **Commands** are marked `#[ember_macros::command]` (shared),
  `(desktop)` or `(server)`. `command_table.rs` names every command once;
  `ember_macros::command_table!` turns it into the desktop's
  `generate_handler!` and the server's dispatch table, so the two cannot list
  different commands by accident.
- **Startup and shutdown** are shared: `init_process` (logging, the runtime,
  the crypto provider) and `setup` (the data folder, database, config,
  identity, approved roots, library scan and network) run in both, the desktop
  adding its tray, window, deep links and updater around them.
  `run_graceful_shutdown` saves everything in both.

### The web interface

- `POST /api/invoke/{command}` with the arguments as JSON, in the camelCase the
  UI already sends. The answer is `{ "ok": value }` or `{ "error": coded }`,
  the same coded error string the desktop returns, so `translateError` works
  unchanged. A command the server does not have answers `server_unsupported`
  and is logged, since a page that still offers it is a bug.
- `GET /api/events` is a WebSocket carrying `{ event, payload }`. A page that
  falls behind is closed with code 4000 and reloads; one whose session ended
  is closed with 4001, asks whether this browser is still signed in, and
  reconnects or shows the sign-in. A page whose first try at the stream fails
  says so and reloads once it opens, at most once a minute. The reload for
  missed events waits while a window is open, something is typed or unsaved, or
  a file is being sent (`runtime/reloading.ts`); a notice offers it meanwhile.
  `emberd:alive` comes every 25 seconds: a page that hears nothing for a minute
  takes the connection for dead. One refused three times right after a good
  session check is called blocked, by a proxy most likely.
- `GET /api/media?path=` serves the library's audio and video for the
  player, with the desktop's `ember-media` checks.
- `GET /api/file?path=` is *Save to this device*: only a file in the library
  index, opened through an approved folder, sent as an attachment. The path is
  in the query because Apache refuses an encoded slash in an address. The page
  asks with `HEAD` first: four files at once for one session, as a browser has
  six connections to a server and the page needs some of them.
- `GET /api/saved/{id}` is *Save to this device* for what the library index
  does not hold: a followed feed's file (`save_feed_item`), a friend's
  attachment (`save_chat_attachment`), a file received in a room or fetched
  from its library (`save_channel_transfer`), and a collection made in the
  Library (`create_collection_for_download`). Each command finds its file as
  its desktop twin finds what it opens, and leaves it under a one-time id the
  page fetches at once; an id is sent once and lapses unfetched after two
  minutes.
- `POST /api/backup` receives a backup to restore, which Settings then inspects
  and restores as it would a picked file. One made by
  `export_backup_for_download` is fetched from `/api/saved/{id}` as above, so
  only the page that gave the password gets it.
- `POST /api/upload?name=` receives any other file the page sends (an IP
  filter, a collection, a web services list, a file for a friend or a room)
  into `<data>/emberd-uploads/<id>/`, and answers with the id. The page then
  calls the command that takes it: `import_ipfilter_upload`,
  `load_collection_upload`, `import_webservices_upload`,
  `send_chat_attachment_upload` or `offer_channel_transfer_upload`, each
  doing what its desktop twin does with a picked path. An id is 32 hex
  digits and names nothing outside that folder. Uploads are cleared at each
  start; a file sent to a friend or a room moves to `emberd-sent/` until it
  has been offered for two weeks, as an attachment waits a week to be taken.
- Sign-in: `/api/session`, `/api/setup`, `/api/login`, `/api/logout`,
  `/api/password`, and `/api/restart` for Settings' restart. `/api/host`
  remembers a public name for `emberd ctl allow-host`.
- **The control socket** serves the same routes to `emberd ctl`, on a Unix
  socket: `/run/emberd/emberd.sock` under systemd (its folder open to the
  `emberd` group), `<data>/emberd.sock` otherwise (`emberd` alone), or where
  `EMBERD_SOCKET` says. A request on it counts as one made with the API token,
  except that a backup or a restore asks for the password there too: the group
  can open the socket but cannot read the token.
- **`/api/health`** answers 200, or 503 once the network has stopped. The Docker
  image's health check asks it through `emberd ctl health`. A network task that
  breaks after five minutes or more stops `emberd` with exit code 1, so systemd
  or Docker's restart policy starts it again; one that could not start, or broke
  sooner, leaves `emberd` up, so the page can be used to put it right.

The pages are the desktop UI built a second time with `npm run build:web`
(into `build-web/`). Vite points `@tauri-apps/api/core`, `/event`, `/window`,
`/webview` and `@tauri-apps/plugin-process` at stand-ins in
`src/lib/runtime/web/`, and `isServer` hides or replaces what a browser cannot
do.

### Sign-in and exposure

- **One password,** stored as an Argon2id hash in `emberd-auth.json`. The
  first one is chosen with the setup code; changing it ends every session, and
  gives the browser that changed it a new one, so a copied cookie ends too.
- **A backup and a restore ask for the password again** (`webPassword` beside
  the command's arguments). A backup is the whole identity, under a passphrase
  its maker chooses, so a browser left signed in is not enough. Requests with
  the API token are not asked.
- **Sessions** are random tokens in an `HttpOnly`, `SameSite=Strict` cookie,
  `Secure` under HTTPS (emberd's own, or a proxy that sends
  `X-Forwarded-Proto: https`), kept by their SHA-256 and dropped after 30 days unused,
  restarts included. A session in use gets a fresh cookie once a day, when its
  last use is written down, so the cookie does not run out on an active one.
- **Every request is checked.** Everything but the files, the health check and
  sign-in needs a session or the API token; the `Origin`, if any, must be this
  server, and over HTTPS an `https://` one; and a request that changes anything must carry `X-Ember-Request`,
  which a form on another site cannot send. There are no CORS headers.
- **`Host` is checked,** against `web.hosts` if it is set, else against the
  names learned. A reverse proxy's domain and a rebound one look the same from
  here, but a rebound page never has a session: the cookie belongs to the name
  it was set for. So a request with a session or the API token is let in by any
  name, and teaches it, as does a sign-in; a failed one teaches nothing. Any
  other request by an unknown public name is refused with 421, in plain text,
  whatever it asks for: a page, the sign-in or the event stream. Before the
  first sign-in since names were kept, by any address or name, unknown ones are
  still answered and logged, or the owner of a domain whose session had run out
  before an upgrade could not sign in. A browser that stays signed in by an
  address or local name does not end that; its next sign-in does. The latest 16
  names are kept in `emberd-auth.json`. From a proxy on this computer every
  public name in `X-Forwarded-Host` has to be known, or listed, as well as the
  one in `Host`. A proxy that passes neither hides the name, so give it
  a fixed `server_name`. `/api/health` and the control socket answer whatever
  the name.
- **Wrong passwords slow down:** three are free, then each address waits twice
  as long as the last time, up to five minutes, even for the right one. Behind
  a reverse proxy every browser comes from the proxy's address, so they share
  one count. An attempt is counted as it starts, so many sent at once are
  slowed like many sent one after another; an IPv6 address counts by its /64,
  the block one machine is given; and the addresses remembered are capped, so
  a flood from many of them cannot grow the list without end. Thirty wrong
  tries in ten minutes from all addresses together make every new address
  wait. An address that logged in within 30 days (the latest 64, since `emberd`
  started and the password last changed) and a signed-in browser giving the
  password again are spared that shared wait, never their own; a session's wrong
  tries count together, whatever addresses they come from. `emberd` does not
  read a proxy's `X-Forwarded-For`, so behind one a stranger's wrong tries
  still make everyone wait.
- **A password check that a password change overtakes fails,** so a sign-in or
  a second change already under way with the old password does not go through.
- **Load has limits.** Two password checks run at once (Argon2 takes a moment
  and 19 MiB each); more wait their turn, or are told after 20 seconds that
  `emberd` is busy. Sign-in requests are at most 16 KiB, 256 connections are
  served at once, event streams included, 32 of them for one address or 128 for
  one on a private network, where a proxy may be (and 64 more on the control socket, counted apart), and a
  connection has 30 seconds to send its headers and 15 to finish a TLS
  handshake. One that takes none of its answer for two minutes is closed; any
  progress starts that over. What a signed-in browser asked for gets an hour,
  since a paused video or download stops reading: a player cut off after that
  asks for the rest by range, while a download has to be started again.
- **The API token** in `emberd-cli-token` lets scripts call the same interface
  with `Authorization: Bearer`, without the same-site checks a browser needs.
  Changing the password replaces it, so a token that leaked with the password
  stops working too.
- **Security headers** on everything: a Content-Security-Policy that allows the
  page's own scripts by hash and nothing else, `nosniff`, `no-referrer`,
  `DENY` for framing, and `no-store` for the interface and the page.
- **The interface's listener is the one socket outside `net_bind`,** on
  purpose: it is for the administrator, and must stay on loopback or the LAN
  when *Connect through* keeps everything else on a VPN.
- ***Connect through* holds each socket to the device** (`SO_BINDTODEVICE`), so
  a VPN that is up without holding the route lets nothing out another way. From
  Linux 5.7 on that needs no privilege, in a container either; before it,
  `CAP_NET_RAW`, which Docker grants to root in the container but not to the
  user the image runs as. Where it is refused `emberd` stays offline and logs
  why. In a container the interface is the container's own (`eth0`, or the VPN's
  when the container shares its network). A device taken down and made again,
  as some VPN clients do to reconnect, takes a restart, which `emberd` does by
  itself ([Running unattended](#running-unattended)). An HTTP
  proxy on loopback cannot be reached from a socket held to another device.
- **Name lookups (DNS) are not kept on it.** They go through the system's
  resolver, which may ask a server outside the VPN; set the VPN's DNS servers
  on the host, or with `--dns` for a container. UPnP's search, made only when
  the interface is not a VPN's, is bound to its address alone.

### Running unattended

- **The web interface's address is taken before anything else starts,** so a
  port in use stops `emberd` with exit code 1 without the networks going up and
  down. It is listened on once Ember has started.
- **Exit code 2 is for what another try does not mend:** the command line, the
  config, or a database from a newer version. The unit does not start `emberd`
  again after it.
- **SIGTERM, SIGINT and SIGHUP stop it cleanly,** at any time once it has
  started, during a restart in place too. Under `nohup` SIGHUP stays ignored.
- **A renewed certificate is taken up within the hour.** `emberd` looks at when
  the two files were written; a pair it cannot use leaves the old one in use,
  with a warning. `emberd` has to be able to read them, which Let's Encrypt's own
  are not made for: `emberd.html` has the certbot hook that copies them for it.
  In Docker mount the folder of the copies rather than the two files, or the
  container goes on seeing the old ones.
- **A chosen network interface that comes back as another device,** as some
  VPNs do to reconnect, takes a restart, which `emberd` does by itself once the
  interface has been back for half a minute, at most every ten minutes, and not
  while a restore or an import waits to be applied.
- **What needs a person is in the log as well as on the page:** an interface
  gone, little space left, bans that could not be read (Ember then stays offline
  until someone accepts it on the page), a new version. Notices of damaged
  settings or a replaced database wait for the first page that opens.
- **The console names who used the web interface:** sign-ins, wrong passwords
  and password changes show the address they came from, so mind that when you
  share an excerpt of the journal. Peers' addresses, and everything in the log
  files, stay pseudonymised. Behind a proxy it is the proxy's address.
- **A day's log file stops at 100 MB,** and seven are kept.
- **A backup sent for a restore is removed after a day,** and one made but not
  fetched after two minutes.

### Folders and files

The desktop app never lets the webview name a folder to write to or share;
`ApprovedRootRegistry` checks every open, write, rename and delete against
the folders the user approved. `emberd` keeps all of that and changes only how
a folder gets approved:

- **The config file names them.** At startup they are written into the
  settings and approved, before anything is indexed. A shared folder taken out
  of the config is unshared at the next start.
- **The share browser lists only what is inside `browse_under`,** and refuses
  to list, open or share anything outside it, whatever path the page sends. A
  folder shared from it can be unshared there.
- **The download folder, `browse_under` and the shared folders the config
  names change only in the config.** The pages show them as set there and offer
  no way to remove them.
- **What the config does not open is not shared, and not forgotten:** a folder
  shared from the page, in the desktop app that had this data before, or by a
  restored backup, or kept for a channel library, that neither `shared` nor
  `browse_under` covers. The Library page names the shared ones. Open one in the
  config and it is shared again from the next start, as it was; the desktop app
  shares them again too. A folder taken out of `shared` itself is unshared.
- **Deleting is for good,** so the pages delete only files in the download
  folder, unless `allow_delete` is set.
- **An empty download folder that held unfinished downloads stops the start.**
  It is most likely a drive not mounted yet, and Docker puts an empty folder in
  its place; going on would record every download as lost. If you emptied it on
  purpose, make a folder named `Temp` in it, which gives those downloads up.
  Without Docker, `emberd` usually knows where the drive is mounted, and starts
  with those downloads waiting for it.
- **Finished files get the permissions of any new file** under the process's
  umask, and the group of a setgid folder, so other programs can read them.
  `Downloads` is made as open as the folder it is in. One made by 1.9.4 or
  earlier stays closed to others until you open it.

To let a media server or Samba read the downloads, give the folder a group of
its own. Do not use the `emberd` group: its members can control `emberd`.

```sh
sudo groupadd media
sudo usermod -aG media jellyfin
sudo chown emberd:media /srv/emberd/downloads
sudo chmod 2750 /srv/emberd/downloads
sudo systemctl edit emberd     # add: [Service] and SupplementaryGroups=media
sudo systemctl restart emberd jellyfin
# Only if 1.9.4 or earlier made the Downloads folder:
sudo chgrp -R media /srv/emberd/downloads/Downloads
sudo chmod -R g+rX /srv/emberd/downloads/Downloads
sudo find /srv/emberd/downloads/Downloads -type d -exec chmod g+s {} +
```

### Keys at rest

On the desktop, `secret_store.rs` seals `identity.json` and `cryptkey.dat`
with the system keyring, or on Linux with a key derived from
`/etc/machine-id`. A server rarely runs a keyring and a container often has no
machine-id, so `emberd` seals them with a **key file** of its own: 32 random
bytes made on first start, readable by `emberd` alone, recorded as its own key
source in each sealed file. Keep it with the data in backups; without it the
data folder cannot be read. (On Windows, where `emberd` is not shipped, the
account's DPAPI key is used as on the desktop.)

### Restarting

Settings' restart (after a restore, or changing the network interface) stops
Ember with everything saved and starts it again in the same process, by
`exec`, so systemd and Docker see one service throughout. The page shows
*Lost the connection to emberd*, reconnects, and reloads once nothing would be
lost by it.

A lock file, `instance.lock` in the data folder, keeps a second `emberd`, or
the desktop app, from opening the same data.

## Features by build

**Not on the server,** with what stands in:

- The tray, closing to the tray, starting minimized, the window's position,
  the splash screen and the popped-out chat window.
- Starting at login: the systemd unit or Docker's restart policy.
- Desktop notifications: the browser shows the same ones while the page is
  open, once it is allowed to in Settings, which needs HTTPS or `localhost`.
  In-app pop-ups stay.
- Watching the clipboard for links, and `ed2k://` links from other programs:
  pasting into the page, which reads the browser's clipboard.
- The Recycle Bin or Trash: deleting a file in the Library, or a finished
  download's file, deletes it outright, and the confirmation says so, as
  nothing on a server empties a trash.
- Keeping the computer awake, and *When downloads finish*.
- Separate folders for finished and unfinished files: both stay in the download
  folder.
- *Open file*, *Show in folder*, *Open log folder* and the external player:
  *Save to this device* (for the Library, finished downloads, followed
  feeds' files, friends' attachments and files received in rooms), the
  in-page player, and the log path shown in About.
- Native pickers: the config file for folders, and a file sent from the
  browser for everything else that opens a file: a backup, an IP filter, a
  collection, a web services list, and a file for a friend or a room. A
  collection made in the Library is saved by the browser. eMule's or aMule's
  folder is typed, under `browse_under`, and an import there shares only
  folders under `browse_under`, takes unfinished downloads only from them or
  the eMule folder itself, and never sets the download folder, which is the
  config's.
- Silent updates and the in-app installer: emberd is updated the way it was
  installed. *Share every Ember release* works as on the desktop, from a check
  of its own each hour (`release_fetch::seed_newest_release`) with the
  manifest and every file verified as the updater verifies them.
- The Windows Firewall fix, the AppImage font workaround, and dragging files
  onto the Library.

**Everything else is the same,** as listed under
[What the user gets](#what-the-user-gets).

## Where it lives and how it ships

- **In this repository, on the same branches,** as one crate with the desktop
  app, so a change to shared code is built and tested for both at once.
- **Built on every push.** CI's `emberd` job checks, lints and tests the
  server build on Ubuntu 22.04, and the desktop `check` job builds the web
  interface. `emberd-test-build.yml` builds the x86-64 packages and the Docker
  image from source on demand, unsigned and with no release, as
  `linux-test-build.yml` does for the desktop packages.
- **Released with the desktop app, under the same version and tag.** It speaks
  the same network formats and its pages are the desktop UI, so one set of
  release notes holds for both. In `release.yml`, `build-emberd` builds it on
  Ubuntu 22.04 for x86-64 and ARM64 and packages it with
  `packaging/emberd/package.sh`; `sign-publish` attaches the tarballs and
  `.deb`s with their SHA-256 list, from a folder of their own, so nothing signs
  them with the updater key and `emberd` stays out of `latest.json`: the
  desktop updater never offers it. The release policy and its tests hold all
  of that, and `add-linux-platforms.mjs` refuses an `emberd` package outright.
- **GitHub signs where the packages come from.** `attest-emberd` runs once the
  draft is made, in a job that can do nothing else, since its token signs in the
  repository's name. The release does not wait for it.
- **The Docker image is pushed when the release is published,** by
  `emberd-image.yml`: made from the release's own tarballs, checked against
  their SHA-256, on an x86-64 and an ARM64 runner, and joined into one image on
  `ghcr.io`. It waits for publishing, as `latest.json` does, so `latest` never
  moves to a draft. The jobs that can push compile nothing.
- **A fix only `emberd` needs** goes out with the next release. Every release
  builds both, so the desktop gets the new version number too.

## Still to do

- **A security review by a person** who did not write the interface. It has
  had an automated one, by a reviewer that was not its author, besides the
  fuzzing and the tests under load below.

## Testing

- The Rust suite runs against both builds, on Windows and Linux.
- The interface's own tests cover the same-origin rule, the cookie, the
  Content-Security-Policy, the saved file's name, the config file's rules
  (including folders the settings would refuse), and the sign-in: the setup
  code, wrong passwords slowing down, sessions, and a password change keeping
  the browser that made it.
- The shared code's tests cover the host stand-ins: command arguments and
  results, state, events and confirmations. The browser's stand-ins have tests
  of their own: a refused request before sign-in never reloads the page, and a
  link opens only as a web address.
- A settings file reset because it cannot be read keeps the network interface
  it named, so a reset cannot send traffic out of another one, on the desktop
  as on `emberd`.
- **Fuzzing:** what a request with no session reaches (its cookies, token and
  `Origin`, the saved file's name, the setup code, upload names and the paths
  of `/api/file` and `/api/media`) and `emberd ctl`'s reading of answers,
  chunked or not, run through thousands of generated inputs each, which must
  never panic and must keep their guarantees.
- **Under load:** wrong passwords sent from eight threads at once are slowed
  as if sent in turn, an IPv6 network counts as one address, and a flood from
  thousands of addresses keeps the list of them bounded.
- **`emberd ctl`:** its arguments, an ID by its start or its hash, adding a
  link starts each file once and never trusts a digest the link claims, and a
  refusal prints its reason.
- **Packaging:** `package.sh` run on the release build, then the tarball and
  the `.deb` read back: every file and its mode and owner, the control file's
  dependencies (glibc and libgcc only, as `dpkg-shlibdeps` reads them), the
  conffile, the checksums, the unit through `systemd-analyze verify`, and the
  maintainer scripts run against stand-ins for a first install, an upgrade, a
  removal and a purge. The config file it ships is read by `emberd`'s own
  parser in the Rust suite. CI runs the same check on both machines' packages
  before a release takes them.
- **Offline, on Linux, for 1.8.0:** the release build packaged and checked as
  above, then `emberd` run with the network held offline as below: every
  `emberd ctl` command and its refusals, a collection, an IP filter and a web
  services list sent as uploads, twelve wrong passwords at once (three
  checked, nine told to wait), a 20 KB sign-in refused, 256 connections held
  and the next turned away, half a request let go after 30 seconds, and a
  clean stop on SIGTERM. In a browser, the notifications setting and the
  upload buttons.
- Before this landed, `emberd` was run on a scratch data folder with the
  network held offline by a network interface that does not exist, and every
  page was used from a browser: the first visit and its setup code, signing in
  and out, a wrong and a changed password, the share browser inside and
  outside `browse_under`, its confirmation, sharing and unsharing, *Save to
  this device*, a backup downloaded and restored from an upload, Settings'
  restart, and the page reconnecting after `emberd` was stopped and started
  again. Every page was visited with `emberd` logging any command it does not
  have; none was asked for.

## Decisions

These were the open questions. Each is settled here with its reason, so it is
not reopened without a new one.

- **The name is `emberd`:** the binary, the package, the systemd unit and the
  Docker image, with `emberd passwd` for the password and `emberd ctl` for the
  command line to come. In Ember, *server* already means an eD2K server or the
  Rendezvous server, so `ember-server` would read as one of those. A trailing
  `d` is what Linux administrators expect of a daemon, and what aMule's
  `amuled` taught eMule's users.
- **The first release includes the web interface.** The people asking for this
  run it on a machine they reach over the network, and from a command line they
  could only manage downloads: search, friends, chat, rooms and feeds need the
  pages.
- **Linux only at first.** The requests are for Linux machines, NAS boxes and
  Docker, and the Docker image also covers Synology, Unraid and TrueNAS. On
  Windows the desktop app already starts at login, sits in the tray and
  updates itself. `emberd` builds and runs on Windows (it was tested there),
  but a Windows service would need its own wrapper and installer.
- **Plain HTTP is allowed beyond loopback, and said aloud.** The design first
  refused to listen on the network without HTTPS. That turns the most common
  setup, a home server reached from the same network, into certificates before
  the first page loads, and the people it stops are the ones least able to
  set one up. So it listens, warns in the log at every start, and the sign-in
  page says the password travels unencrypted.
- **The desktop app does not offer the web interface yet.** It would put a
  network service on the computer that holds the user's own files, and the
  reason to do it, using Ember from a phone, is met by running `emberd` at
  home. Once `emberd`'s interface has had its security review and some months
  of use, the desktop can offer it behind a switch: off by default, on the
  local network only, and with no more power over folders than the pages have.
- **The browser can share and unshare folders inside `browse_under`, and
  nothing more.** Sharing only reads files, and `browse_under`, empty unless the
  operator sets it, bounds what a stolen session could publish. The download
  folder is where files from strangers are written, so it changes only in the
  config, as do `browse_under` and the shared folders the config names.
