# Example

This is a small NixOS flake with three machines that keep their secrets with secret-sauce.
`flake.nix` takes `sauce` from the checkout around this folder, so every command here runs the `sauce` of the same commit.

The age keys of this example are throwaway keys, and their private halves are in `snakeoil/`.
Everybody can read them, so that you can try every command, and so that the checks of this repository can start a machine.
Never keep a private key in your own repository.

## The machines

- `notes` runs HedgeDoc and Miniflux with one PostgreSQL, Kanidm for their logins, a restic backup of the database, and ddclient.
  It also gets a certificate for `*.example.com` with a DNS challenge at Cloudflare, and sends its free disk space to Home Assistant every hour.
- `backup` copies the restic folder of `notes` every day over SSH, and mirrors the GitHub repository `example/notes` every day.
- `offsite` copies the same folder from another building, and runs `restic check` every week.
  When the check fails, it sends a Telegram message.

| Secret | Defined in | Read by |
|---|---|---|
| `hedgedoc/db-password` | `services/hedgedoc.nix` | `notes`, in `services/hedgedoc.nix` and `services/postgresql.nix` |
| `hedgedoc/session-secret` | `services/hedgedoc.nix` | `notes`, in the template of `services/hedgedoc.nix` |
| `kanidm/idm-admin-password` | `services/kanidm.nix` | `notes` |
| `sso/hedgedoc`, `sso/miniflux` | the loop over `sso.clients` in `services/kanidm.nix` | `notes` |
| `ddclient/api-token` | `services/ddclient.nix` | `notes` |
| `restic/password` | `services/restic.nix` | `notes`, and `offsite` through `sauce.read` in `services/restic-check.nix` |
| `backup/ssh-key` | `services/rsync.nix` | `backup` and `offsite`, and `notes` trusts its public half in `services/openssh.nix` |
| `acme/cloudflare-token`, `cloudflare/admin-token` | `services/acme-dns.nix` | `notes` |
| `home-assistant/url`, `home-assistant/token` | `services/home-assistant.nix` | `notes` |
| `mirror/github-token` | `services/mirror.nix` | `backup` |
| `telegram/bot-token` | `services/telegram.nix` | `offsite` |

Each file in `services/` is a NixOS module, and each file in `machines/` imports the modules of one machine and gives its public key.
Two machines that import one module share its secret.
A module that only reads a secret from another machine says so with `sauce.read = [ "restic/password" ];`.
A new SSO client is one `sso.clients.<name>` block in the file of its service, and the loop in `services/kanidm.nix` gives it a secret with a `generator`.

## Walk through the commands

Open a shell with the `sauce` of this checkout, in this folder.

```sh
nix shell ..#sauce
```

See what the machines declare.

```sh
sauce list
```

```
NAME                       MACHINES        MADE BY               SET  EXPIRES  STATE
acme/cloudflare-token      notes           cloudflare-token                    ✗
backup/ssh-key             backup,offsite  ssh-ed25519                         ✗
cloudflare/admin-token     notes           set                                 ✗
ddclient/api-token         notes           set                                 ✗
hedgedoc/db-password       notes           alphanum, 40<48                     ✗
hedgedoc/session-secret    notes           base64url, 32 B                     ✗
home-assistant/token       notes           home-assistant-token                ✗
home-assistant/url         notes           set                                 ✗
kanidm/idm-admin-password  notes           alphanum, 40<48                     ✗
mirror/github-token        backup          github-pat                          ✗
restic/password            notes,offsite   once alphanum, 40<48                ✗
sso/hedgedoc               notes           alphanum, 40<48                     ✗
sso/miniflux               notes           alphanum, 40<48                     ✗
telegram/bot-token         offsite         telegram-bot-token                  ✗
The facts are encrypted, so expiry, changed generators and revoke are not checked, because no private key of an admin is set, in --identity, SAUCE_IDENTITY, SOPS_AGE_KEY, SOPS_AGE_KEY_FILE, SOPS_AGE_KEY_CMD or the sops key file in XDG_CONFIG_HOME or ~/.config.
```

`✓` marks a secret whose file exists, and `✗` a secret whose file is missing.
The last line is on stderr, and it says that `sauce list` has no key to open the facts.
Without a key that can read the facts, `SET` and `EXPIRES` stay empty.

If the key file is found but none of its keys can read the secrets, `sauce list` and `sauce status` report the file once.
Use `--identity <key-file>` to pick another key.
Set `NO_COLOR` to turn off terminal colors.
On a terminal, `sauce list` colors the folder of each name, such as `backup/`, in blue, magenta or cyan.
The color comes from the folder text, so a folder has the same color on every run.

A command that takes longer than a moment shows its current step on one line of stderr, such as `⠋ Evaluating machines…`.
The line shows only when stdout and stderr are terminals and `TERM` is not `dumb`, and sauce erases it before it prints a result, an error or a prompt.

Make every secret that `sauce` can make.

```sh
sauce generate
```

```
✓ Created backup/ssh-key, backup/ssh-key.pub
✓ Created hedgedoc/db-password
✓ Created hedgedoc/session-secret
✓ Created kanidm/idm-admin-password
✓ Created restic/password
✓ Created sso/hedgedoc
✓ Created sso/miniflux

acme/cloudflare-token  Cloudflare token, 1 zone, Zone Read and DNS Write, 90 days
? Create acme/cloudflare-token at api.cloudflare.com? [Y/n] n
○ Skipped acme/cloudflare-token

home-assistant/token  Home Assistant token, 3650 days
? Set up home-assistant/token? [Y/n] n
○ Skipped home-assistant/token

mirror/github-token  fine-grained GitHub token, example, 90 days
? Set up mirror/github-token? [Y/n] n
○ Skipped mirror/github-token

telegram/bot-token  Telegram bot token, no expiry
? Set up telegram/bot-token? [Y/n] n
○ Skipped telegram/bot-token

✓ 7 created
! 7 secrets have no value. Set them with:
    sauce set cloudflare/admin-token
    sauce set acme/cloudflare-token
    sauce set ddclient/api-token
    sauce set home-assistant/url
    sauce set home-assistant/token
    sauce set mirror/github-token
    sauce set telegram/bot-token
```

On a terminal, `sauce generate` then offers to set up each token with an `issuer`, and Enter says yes.
Answer `n` for now, and the section Issued tokens below sets them up.

Each secret is encrypted for the admin keys and for the machines that read it, so this needs no private key.
A second run creates nothing, offers the same tokens again, and lists the secrets that still have no value.
It prints `No files changed.` only when every secret has a value.
When a machine starts or stops reading a secret, `sauce generate` shows the exact keys that change and asks before it writes any file.
Re-encrypting existing files needs the private key of an admin.

`sauce generate --dry-run` prints the same action lines without writing any files or asking for a key.
It lists files to create, files to re-encrypt, and secrets whose value you must supply.

`ddclient/api-token` comes from your DNS provider, so you paste it in at a hidden prompt.

```sh
sauce set ddclient/api-token --expires 2027-05-15
```

```
  API token for the DNS zone example.com, made in the dashboard of the DNS provider.
? ddclient/api-token:
✓ Saved ddclient/api-token (v1, expires 2027-05-15)
```

`sauce set` also reads the value from a pipe, as it is, with no newline removed.
When the machines declare other readers than the file has, `sauce set` lists the keys that change and asks before it takes the value, as `sauce generate` does.
With the value on a pipe there is no question, so `--yes` approves the change.
A key that loses access while the value stays the same marks the secret `revoke`.

When the value is a PEM certificate, `sauce set`, `sauce edit` and `sauce import` take its `notAfter` as the expiry date, so `--expires` is for a token.
`sauce set --expires` wins over the date of a certificate.
A bundle gives the date of its first certificate, and a value that is no certificate gets no date from `sauce`.
`sauce edit` keeps the old date when the new value is no certificate.
A certificate whose `notAfter` is the `GeneralizedTime` `99991231235959Z`, which says that it never ends, gives no date, and `sauce edit` clears the old date for it.
A certificate with a `notBefore` or a `notAfter` before 1970 cannot be decoded, and it gives no date.

Look at the secret.

```sh
sauce get ddclient/api-token
```

```
name: ddclient/api-token
file: example/secrets/ddclient/api-token.sauce.yaml
note: API token for the DNS zone example.com, made in the dashboard of the DNS provider.
machines: notes
readers: admin, notes

Facts are locked. Run `sauce get ddclient/api-token --identity <admin-key-file>`.
```

Give it the throwaway admin key of this example.

```sh
export SAUCE_IDENTITY=snakeoil/admin.key
sauce get ddclient/api-token
```

```
name: ddclient/api-token
file: example/secrets/ddclient/api-token.sauce.yaml
note: API token for the DNS zone example.com, made in the dashboard of the DNS provider.
machines: notes
readers: admin, notes
version: 1
set: 2026-11-24
expires: 2027-05-15
made by: sauce set

To use the value: sauce get ddclient/api-token --copy
To edit it: sauce edit ddclient/api-token
```

`sauce get ddclient/api-token --print` writes the value to stdout and nothing else, so it works in a pipe.

With the key of an admin, `sauce list` opens the facts and shows how long ago each value was set and how long until it expires.
If the recorded set date is ahead of today's UTC date, `SET` shows that date instead of an age.
It marks `!` for a secret that needs attention in `sauce status`.

```sh
sauce list
```

```
NAME                       MACHINES        MADE BY               SET    EXPIRES  STATE
acme/cloudflare-token      notes           cloudflare-token                      ✗
backup/ssh-key             backup,offsite  ssh-ed25519           today           ✓
cloudflare/admin-token     notes           set                                   ✗
ddclient/api-token         notes           set                   today  in 172d  ✓
hedgedoc/db-password       notes           alphanum, 40<48       today           ✓
hedgedoc/session-secret    notes           base64url, 32 B       today           ✓
home-assistant/token       notes           home-assistant-token                  ✗
home-assistant/url         notes           set                                   ✗
kanidm/idm-admin-password  notes           alphanum, 40<48       today           ✓
mirror/github-token        backup          github-pat                            ✗
restic/password            notes,offsite   once alphanum, 40<48  today           ✓
sso/hedgedoc               notes           alphanum, 40<48       today           ✓
sso/miniflux               notes           alphanum, 40<48       today           ✓
telegram/bot-token         offsite         telegram-bot-token                    ✗
```

See what needs attention.

```sh
sauce status
```

```
○ acme/cloudflare-token   unset  sauce set acme/cloudflare-token
○ cloudflare/admin-token  unset  sauce set cloudflare/admin-token
○ home-assistant/token    unset  sauce set home-assistant/token
○ home-assistant/url      unset  sauce set home-assistant/url
○ mirror/github-token     unset  sauce set mirror/github-token
○ telegram/bot-token      unset  sauce set telegram/bot-token
```

It lists a secret with no file, a file that no machine declares, and a file whose readers differ from the declaration.
If you supply the value for a secret and it has no file, `sauce status` shows `unset`.
With the key of an admin it also lists a secret that expires in the next 30 days, a secret marked `revoke`, and a secret whose generator changed.

When the provider renews the token, change its date and keep the value.

```sh
sauce expire ddclient/api-token 2028-05-15
```

```
ddclient/api-token expires on 2028-05-15
```

`sauce expire <name> --clear` removes the date.
`sauce expire` keeps the value, the version, the set date and the other facts, and it encrypts the file again for the declared readers, so it needs the key of an admin.
It refuses a file whose readers differ from the declaration, as `sauce edit` does, and a file whose value has another padding step than the declaration gives, and `sauce generate` encrypts that file again first.
`sauce set --expires` takes a new value too, and a terminal would ask for it, so the date alone has its own command.

Find a secret by a part of its name.

```sh
sauce search
```

The list draws on the terminal, with no value, and narrows as you type.

```
? Secret › sso
❯ sso/hedgedoc               notes           generator encoding=alphanum min=40 max=48
  sso/miniflux               notes           generator encoding=alphanum min=40 max=48
  hedgedoc/db-password       notes           generator encoding=alphanum min=40 max=48
  hedgedoc/session-secret    notes           generator encoding=base64url bytes=32
  kanidm/idm-admin-password  notes           generator encoding=alphanum min=40 max=48
  restic/password            notes,offsite   once encoding=alphanum min=40 max=48
  home-assistant/token       notes           sauce set
  backup/ssh-key             backup,offsite  generator keypair=ssh-ed25519
  home-assistant/url         notes           sauce set
```

Enter prints the name, so `sauce get "$(sauce search)" --print` works.
With no terminal, `sauce search sso` prints the names that hold `sso`, one on each line.

Make new values for the SSO client secrets.

```sh
sauce rotate 'sso/*'
```

```
  sso/hedgedoc
  sso/miniflux
? Rotate these 2 secrets? [y/N] y
✓ Rotated sso/miniflux (v2)
✓ Rotated sso/hedgedoc (v2)
```

In a pattern, `*` stands for any text, `/` included, and an exact name rotates with no question.
`sauce rotate` needs the key of an admin, because it keeps the encrypted facts and counts the version on.
It refuses a `once` secret, because a new restic password would lock you out of the old backups.

```sh
sauce rotate restic/password
```

```
error: restic/password is `once`, and a new value would lose what the old one protects
```

Change values in your editor.
`sauce edit` opens one YAML buffer, with the note of each secret above its entry and a row of what `sauce list` shows: how the value was made, its bound, its expiry date and its machines.

```sh
sauce edit ddclient/api-token
```

```yaml
# sauce edit 'ddclient/api-token'

# API token for the DNS zone example.com, made in the dashboard of the DNS provider.
# notes
ddclient/api-token: example-token
```

```
edited ddclient/api-token, version 2
```

To edit every secret that matches a pattern in the same buffer, quote it so the shell does not expand `*`.

```sh
sauce edit 'ddclient/*'
```

Only the values that you change are encrypted again, so the git diff names only those.
A value with more than one line is a `|` block, and a value that a plain line cannot hold comes in double quotes.
A secret that you bring yourself and that has no file yet is an empty entry, and a value there makes its file.
A secret that a generator or `once` makes opens too, with its recipe, such as `generated alphanum, 40<48`, and an edit makes it a value that you set.
With a pattern, the buffer leaves out key pairs and generated secrets with no file yet, each as a row at the end with the command that changes it, such as `# ○ sso/hedgedoc  no file yet  sauce generate`.
`sauce edit '*'` is refused, because it would show every secret at once, and any other pattern opens.

When the saved buffer has an error, the editor opens again with `# error: line N: …` lines at the top, and your edits stay.
Save it with no change, or quit the editor with an error, such as `:cq` in vim, to leave without a write.
When another writer changed a secret while the editor was open, that secret keeps the other value, `sauce edit` names it, and the other changes are written.

`sauce edit` writes the buffer to a file with mode 0600, in a folder of its own in `$XDG_RUNTIME_DIR`, and removes the folder when the editor closes.
It refuses to start when another user can change `$XDG_RUNTIME_DIR` or a folder above it.

When the first word of `$EDITOR` is `vim` or `nvim`, by its file name, and `$EDITOR` has no quote, `sauce` starts the editor with no swap file, no backup, no undo file, no `patchmode` file and no viminfo or shada file, so a vimrc that keeps them in your home folder does not get the value.
An `$EDITOR` with a quote or that starts with a variable assignment, such as `VIM=/opt/vim vim`, a wrapper script and any other editor get no options from `sauce`.
Turn off the swap, backup, undo and history files that such an editor keeps outside the runtime folder.

Remove the file of a secret after you remove its declaration from Nix, such as the made-up `old/api-token` here.

```sh
sauce remove old/api-token
```

```
These files get removed:
  old/api-token (example/secrets/old/api-token.sauce.yaml)
Remove them? [y/N] y
removed old/api-token (example/secrets/old/api-token.sauce.yaml)
```

`sauce remove` refuses a secret that a machine still declares, and names the machines.
It takes a name or a quoted pattern, as `sauce rotate` does, and a pattern skips the secrets that a machine declares.
It removes a file that `sauce status` lists as `no machine declares it`, unless a machine declares the name in that file at another path.
It needs no key, and it asks on a terminal.
Without a terminal it needs `--yes`, and `--dry-run` lists the files and removes none.

Copy a value to paste it somewhere.

```sh
sauce get ddclient/api-token --copy
```

```
Copied ddclient/api-token to the clipboard for 30 seconds. A clipboard history of the desktop keeps a copy of its own.
```

It needs `wl-copy` or `xclip`.
Over SSH with no display it stops with an error and puts the value nowhere.

## Issued tokens

A secret with an `issuer` is a token that a provider makes.
The `type` of the issuer names the plugin, and the other keys say what the token needs.

- `acme/cloudflare-token` is a `cloudflare-token`, and `sauce` makes it at Cloudflare with `cloudflare/admin-token`, a token with the API Tokens Edit permission that you set by hand.
- `mirror/github-token` is a `github-pat`, and `sauce` prints a link to the GitHub page with the fields filled in.
- `home-assistant/token` is a `home-assistant-token`, and its `url` is the secret `home-assistant/url`, so `sauce` asks for the address first.
  Make it as an administrator of Home Assistant, because the service posts a state, and [`APIEntityStateView.post`](https://github.com/home-assistant/core/blob/dev/homeassistant/components/api/__init__.py) refuses any other user.
- `telegram/bot-token` is a `telegram-bot-token`, with the steps in @BotFather.

Run `sauce generate` again to set them up.
The values here are fake, and Cloudflare gets `n` because this example has no Cloudflare account.

```sh
sauce generate
```

```
acme/cloudflare-token  Cloudflare token, 1 zone, Zone Read and DNS Write, 90 days
? Create acme/cloudflare-token at api.cloudflare.com? [Y/n] n
○ Skipped acme/cloudflare-token

home-assistant/token  Home Assistant token, 3650 days
? Set up home-assistant/token? [Y/n] y
  The address of Home Assistant, such as https://home.example.com:8123
? home-assistant/url (required by home-assistant/token):
✓ Saved home-assistant/url (v1)
Manual steps:
  1. Open https://home.example.com:8123/profile/security, the Security tab of your profile.
  2. Under Long-lived access tokens, choose Create token, and name it home-assistant/token 2026-11-24. Home Assistant refuses a name that another of your tokens has.
  3. The old token works until you delete it.
  4. Copy the token. Home Assistant shows it one time only.
? Paste token for home-assistant/token:
✓ Saved home-assistant/token (v1, expires 2036-11-21)

mirror/github-token  fine-grained GitHub token, example, 90 days
? Set up mirror/github-token? [Y/n] y
Manual steps:
  1. Open https://github.com/settings/personal-access-tokens/new?name=mirror%2Fgithub-token&target_name=example&expires_in=90&contents=read
  2. Under Repository access, choose Only select repositories, and pick notes.
  3. Generate the token and copy it.
? Paste token for mirror/github-token:
→ Checking mirror/github-token at api.github.com… rejected
error: api.github.com rejected mirror/github-token
Nothing changed.
○ Skipped mirror/github-token

telegram/bot-token  Telegram bot token, no expiry
? Set up telegram/bot-token? [Y/n] y
Manual steps:
  1. Open a chat with @BotFather at https://t.me/BotFather.
  2. To use the token that the bot has now, send /mybots, pick the bot, and choose API Token.
  3. To make a new bot, send /newbot and answer with its name and its username.
  4. Replacing the token of an existing bot ends the old token. A running bot fails until the next deploy.
  5. To replace it, send /token and pick the bot.
  6. Copy the token that BotFather shows.
? Paste token for telegram/bot-token:
✓ Saved telegram/bot-token (v1)

✓ 3 saved
! 3 secrets have no value. Set them with:
    sauce set cloudflare/admin-token
    sauce set acme/cloudflare-token
    sauce set mirror/github-token
```

The Home Assistant token gives its expiry itself.
GitHub rejects the fake value, so `mirror/github-token` stays unset.
`sauce set acme/cloudflare-token` asks for `cloudflare/admin-token` first, and then makes the token at Cloudflare.

`sauce list` shows the plugin in `MADE BY`.
These are the rows of the issued tokens and of the secrets that they refer to.

```sh
sauce list
```

```
NAME                       MACHINES        MADE BY               SET    EXPIRES   STATE
acme/cloudflare-token      notes           cloudflare-token                       ✗
cloudflare/admin-token     notes           set                                    ✗
home-assistant/token       notes           home-assistant-token  today  in 3650d  ✓
home-assistant/url         notes           set                   today            ✓
mirror/github-token        backup          github-pat                             ✗
telegram/bot-token         offsite         telegram-bot-token    today            ✓
```

`sauce edit` shows the plugin in the row of the token, and it warns about a new value that does not have the shape of the token, with no network.

```sh
sauce edit 'telegram/*'
```

```yaml
# sauce edit 'telegram/*'

# telegram-bot-token  offsite
telegram/bot-token: 123456789:AAExample-NotARealBotToken_OnlyForTheReadme
```

```
No value changed.
```

```sh
sauce status
```

```
○ acme/cloudflare-token   unset  sauce set acme/cloudflare-token
○ cloudflare/admin-token  unset  sauce set cloudflare/admin-token
○ mirror/github-token     unset  sauce set mirror/github-token
```

## Deploy

A flake sees only the files that git tracks, so add the secrets before you build a machine.

```sh
git add secrets
```

Without that step, `nix build .#nixosConfigurations.backup.config.system.build.toplevel` stops at evaluation and names each secret that it cannot see.

```
       Failed assertions:
       - sauce.secrets."backup/ssh-key" has no file at example/secrets/backup/ssh-key.sauce.yaml. Run `sauce generate` to make it, or `sauce import` or `sauce set backup/ssh-key` to keep a value that you have, and then `git add` the file, because a flake in git does not see a file that git does not track.
       - sauce.secrets."mirror/github-token" has no file at example/secrets/mirror/github-token.sauce.yaml. Run `sauce generate` to make it, or `sauce import` or `sauce set mirror/github-token` to keep a value that you have, and then `git add` the file, because a flake in git does not see a file that git does not track.
       - The ‘fileSystems’ option does not specify your root file system.
       - You must set the option ‘boot.loader.grub.devices’ or 'boot.loader.grub.mirroredBoots' to make the system bootable.
```

The last two lines are there because the machines of this example leave out their disks and boot loader.
`mirror/github-token` has no file until you set a real token, so `backup` builds only after that.

On the machine, at every activation, `sauce-install` opens each `.sauce.yaml` file of the machine with the key in `sauce.identityFile` or with a key in `sauce.age.sshKeyPaths`.
It writes each secret to `/run/sauce/<name>`, and each template to `/run/sauce/rendered/<name>`, on a ramfs, with the owner and mode of the declaration.
It restarts the units in `restartUnits` of a secret or template whose value changed.
When one file does not open, the activation fails and the secrets of the last activation stay in place.
The Nix store of the machine holds only the encrypted files.

## Your own repository

Add this repository as the flake input `secret-sauce`, and import `secret-sauce.nixosModules.default` in each machine, as `flake.nix` here does.
Then this shell gives the `sauce` of your lock file.

```sh
nix shell --inputs-from . secret-sauce#sauce
```

Make an age key for yourself with `age-keygen`, and put its public key in `sauce.adminRecipients.age`.
`sauce` also finds the age key that you use with sops, and uses the first source that is set, in this order:
`--identity` or `SAUCE_IDENTITY`, `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_KEY_CMD`, then `sops/age/keys.txt` in `XDG_CONFIG_HOME` and in `~/.config`.
`SOPS_AGE_KEY` holds the key itself, and `sauce` keeps it out of the programs that it starts, except `sops` in `sauce import`.
`SOPS_AGE_KEY_CMD` is a command that prints the key on stdout.
`sauce` splits it into words as sops does, starts it with no shell and no stdin, waits for it as sops does with no time limit, and refuses more than 64 KiB of output.
Its stderr goes to your terminal as it is, and its words are visible in the process list, so keep the key out of both.
sops reads all of its sources together, and `sauce` reads only the first one that is set.
`sauce` skips an empty `SOPS_AGE_KEY` or `SOPS_AGE_KEY_CMD`, and it does not set `SOPS_AGE_RECIPIENT` for the command.
`sauce` keeps the key in memory, and an error names the source and never the key.
On each machine, make its key with `age-keygen -o /var/lib/sauce/host.key`, and put the public key that it prints in `sauce.recipient` of that machine.
A machine that runs openssh can use its ed25519 host key instead, as sops-nix does: `sauce.age.sshKeyPaths` holds it by default, and `sauce.recipient` takes the line of `/etc/ssh/ssh_host_ed25519_key.pub` or the `age1...` that `ssh-to-age` prints for it.
Then run `sauce generate`, `git add` the secrets, and deploy.
