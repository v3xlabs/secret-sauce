# Design

secret-sauce is a secret manager for NixOS, heavily inspired by sops and sops-nix.

It keeps what they get right.
Secrets sit encrypted in git next to the config that uses them, each host decrypts its own at activation, and nothing readable lands in the Nix store.

What it adds is everything around that.
Making a secret, rotating it, finding it again, and reading one without opening all the others should each take one command.

## Two pieces

secret-sauce ships as a `sauce` command and a `sauce` NixOS option.

You run the command on your workstation, inside your flake.
It creates, encrypts, lists and rotates secrets.

The option goes in your NixOS config.
It says which secrets a host needs and where they appear, and it brings a small program that decrypts them when the host activates.

## Defining a secret

If you know sops-nix, this looks familiar.
An entry in `sauce.secrets` names a secret and says who may read it on the host.
What is new is that the entry also says how the secret is made.

```nix
sauce.secrets."kanidm/oauth2/freshrss" = {
  generator = { encoding = "alphanum"; min = 40; max = 48; };
  owner = "kanidm";
};
```

There are four kinds of secret.

A secret with a `generator` is one that `sauce` can make, and make again later.
Passwords between your own services, session keys and OAuth client secrets are this kind.

A secret with `once` is made a single time and then left alone.
Use it for a key that encrypts stored data, where a new value means the old data is gone.

```nix
sauce.secrets."litellm/salt-key".once = { encoding = "alphanum"; min = 40; max = 48; };
```

[LiteLLM derives its encryption key from the salt](https://docs.litellm.ai/docs/proxy/security_encryption_faq#how-is-it-encrypted), so the salt itself does not need a fixed length.
Use a fixed length only when the software requires one, as `bytes` below does.
Keep the recipe of an existing `once` secret.
A shorter bound can prevent re-encryption of its existing value.

`generator` and `once` take the same two shapes, with any of these encodings.

- `min` and `max` give random characters of the alphabet, with a random length between them.
- `bytes = N` gives N random bytes, encoded.
  The length is then fixed, for software that decodes the value and needs an exact byte count.

| Encoding | Alphabet | `bytes` output |
|---|---|---|
| `alphanum` | `A-Z a-z 0-9` | not offered, because it is not a decoding |
| `hex` | `0-9 a-f` | lower case hex |
| `base64` | `A-Z a-z 0-9 + /` | standard base64 with `=` padding, as `openssl rand -base64` |
| `base64url` | `A-Z a-z 0-9 - _` | URL-safe base64 without padding, as RFC 4648 section 5 |
| `digits` | `0-9` | not offered |
| `raw` | every byte | the bytes as they are, for a key file that software reads as bytes; only with `bytes`, with no `prefix`, `min` or `max` |

The bound of `bytes` is the encoded length, so the padding step of the file follows it.
`sauce` refuses a declaration that mixes the two shapes, and `bytes` with an encoding that has no output for it.

```nix
sauce.secrets."app/signing-key".generator = { encoding = "base64"; bytes = 32; };
sauce.secrets."app/cookie-key".generator = { encoding = "base64url"; bytes = 32; };
```

The first value is 44 characters, the second 43.

`generator` and `once` also take an optional `prefix`, a fixed text that `sauce` writes before the random part, for a service whose tokens have a known shape.

```nix
sauce.secrets."ntfy/token".generator = { encoding = "alphanum"; min = 32; max = 32; prefix = "tk_"; };
```

`min` and `max` count the whole value, prefix included, as a service states the limit of a token, so this value is `tk_` and 29 random characters, 32 in all.
`bytes` counts random bytes, which are entropy and not length, so the prefix comes before them and is not one of them.
The evaluation and `sauce` refuse a prefix that is as long as `min` or longer, and `sauce` refuses `bytes = 0`, because no random part is left.
Without `maxLength`, the bound of `min` and `max` is `max`, and the bound of `bytes` is the length of the prefix in bytes of UTF-8 plus the encoded length in bytes of the random part, so the padding step follows it.
`maxLength` covers the prefix and the random part together, and the evaluation refuses one that is too short for them.
A key pair has no prefix.
The prefix is a part of the declaration, so a changed prefix is a changed generator, and `sauce list` and `sauce status` report it as they report any other change.
A value that you bring yourself for such a secret, with `sauce set`, `sauce edit` or `sauce import`, can differ from what the recipe makes: no prefix, with `min` and `max` a character that the encoding does not make or a length outside them, and with `bytes` anything but the one spelling of that many bytes in the encoding, padding and last character included.
`sauce` warns about it and saves it, as "Making and changing secrets" says.

A `generator` with `keypair` instead of `encoding`, `min`, `max`, `bytes` and `prefix` makes a key pair.
`sauce generate` encrypts the private key in the `.sauce.yaml` file and writes the public key as plain text in `<name>.pub` beside it, and `sauce rotate` makes a new pair.
The two files change together.

| `keypair` | Private key | `<name>.pub` | Bound |
|---|---|---|---|
| `ssh-ed25519` | an OpenSSH private key | the OpenSSH public key line | 387 |
| `wireguard` | a Curve25519 key in padded base64, clamped as `wg genkey` clamps it | the public key in padded base64, as `wg pubkey` prints it | 44 |

`<name>.pub` ends in a line feed, for both types, as the output of `wg pubkey` does, so a Nix config that reads the public key with `builtins.readFile` removes it with `lib.removeSuffix "\n"`.
The decrypted private value of a `wireguard` pair is exactly 44 bytes of base64 with no line feed, and `sauce get --print` and the `path` of the secret give those 44 bytes.
The `.sauce.yaml` file is the encrypted envelope around that value, and the line feed of `<name>.pub` is not a part of it.

```nix
sauce.secrets."wg/home".generator.keypair = "wireguard";
networking.wireguard.interfaces.wg0.privateKeyFile = config.sauce.secrets."wg/home".path;
```

`sauce set`, `sauce edit` and `sauce import` refuse a key pair for both types, because a private key that you bring would leave `<name>.pub` with the old public key.

A secret with neither is one you bring yourself, such as an API token from a provider.
You paste it in with `sauce set`.

```nix
sauce.secrets."github/pat" = { };
```

When a provider issues the value, `issuer` says which provider and what the token needs, as "Issuers" says.

A secret with `derive` is made from other secrets, such as an htpasswd file from the passwords of its users, as "Derived secrets" says.

For a larger value, declare its maximum length in bytes.
The bound selects the padding step, so every value up to it has the same size.
A longer value gets a warning and takes the step that holds it, so its file shows a larger size than declared when that step is larger than the step of the bound.
A secret with no `maxLength`, no recipe and no `derive` declares no bound, and its value takes the smallest step that holds it, with no warning, so a value of up to 252 bytes takes the 256-byte step.
The only value that `sauce` refuses for its size is one longer than the largest step holds, 65,532 bytes.

```nix
sauce.secrets."tls/private-key".maxLength = 4096;
```

`maxLength` can also sit next to `generator` or `once`, for a secret whose value you sometimes bring yourself, for example with `sauce import`.
`sauce generate` and `sauce rotate` still make values of the recipe, and the file takes the padding step of `maxLength`.
The evaluation refuses a `maxLength` shorter than the longest value of the recipe, and the error names both numbers.
Adding `maxLength` does not change the `generator` fact, so `sauce status` does not ask for a rotate.
When a changed bound takes a larger padding step, `sauce generate` encrypts the same value again in the new step, with the key of an admin.
A lower bound changes no file, because a larger step can hold a value that was saved over its bound, so `sauce generate` does not open the value to compare it, and only the next write of the value takes the step of the new bound.
A new encryption that keeps the value, for new readers or with `sauce expire` or `sauce update`, keeps the larger of the step of the bound and the step of the file.

On the host, a secret is a file at `/run/sauce/<name>` with the owner and mode you gave it.
Templates work as they do in sops-nix, for the env file that needs two secrets and some plain settings.

```nix
sauce.templates.freshrss-env = {
  owner = "freshrss";
  restartUnits = [ "freshrss.service" ];
  content = ''
    OIDC_CLIENT_SECRET=${config.sauce.placeholder."kanidm/oauth2/freshrss"}
  '';
};
```

Two hosts share a secret by declaring the same name.
Put the declaration in a module that both import and they cannot drift apart.

## Typed values

Not built yet.
`sauce` stores and edits `string` values only, and the rest of this part is a plan.
The edit buffer below is built for strings first, so a list or a map later comes in the same buffer with no migration.

A secret holds a string, a list or a map.
`type` in the declaration says which, and `string` is the default.

One secret has one set of readers and one set of facts.
So a list or a map is for values that share readers, an expiry date and an origin.

An item of a list or a map is a string, a whole number, `true`, `false`, a list or a map.
A whole number is from -9223372036854775808 to 9223372036854775807, which is 64 bits with a sign.
A number outside that range is an error that says to write it as a string.
There is no null and no decimal number.
`sauce` must tell if a value changed, and `1.0` and `1.00` are one number with two spellings.
Write a decimal as a string.
`type` says `list` or `map`, and it says nothing about the items.
An item is a string or a number by how you write it, as in a sops file.

The type is in the declaration only.
The manifest carries it, as it carries `maxLength`, and a `.sauce.yaml` file does not store it.
A machine does not need the type, and one place for it cannot disagree with a second place.
So the file format stays at version 1, and an older `sauce-install` writes the same file from the same bytes.
`sauce` uses the type in two places.
It refuses a value of another shape at a write, and it picks the form of the value in the edit buffer.
`sauce` stops when two machines give one name two types, as it does for two generators.

`generator` and `once` make strings only.
A `list` or a `map` with a `generator` or a `once` fails at evaluation.
The facts belong to the whole secret, so one generated item would need a `version`, a `generator` digest and a `revoke` of its own.
A value that `sauce` makes stays a secret of its own.

`value` holds a string as its bytes, and a list or a map as JSON text.
That JSON has one spelling, with no spaces and with the keys of a map in sorted order.
A key of a map is a string.
A key that comes two times in one map is an error, in the edit buffer and in the JSON of `sauce set`, as it is in a `.sauce.yaml` file.
The padding rule does not change.
The bound is `maxLength`, in bytes of the stored value, and a secret without it declares none.
The step follows the bound and never the size of a value that fits it.
So a reader of the repository sees the type and the bound, and not the number of items or their lengths, unless a value was saved over its bound.

On the host, the file at `/run/sauce/<name>` holds the stored bytes, a string as it is and a list or a map as JSON.
There is no YAML form, no form with one item on each line, no env form and no choice for each secret.
`sauce-install` already reads JSON, and YAML needs a new crate in the program that runs as root.
One item on each line breaks on an item that holds a newline.
systemd, Docker and dotenv read the quotes of an env file in three different ways.
A service that needs another form gets it from a template.

In a template, `config.sauce.placeholder."<name>"` stands for the whole stored value, for every type.
`config.sauce.item` stands for one item of a list or a map.
It takes the name of the secret and a path.
In the path, a key of a map is a string, and an index of a list is a number that starts at 0.
`config.sauce.item` fails at evaluation for a name that the machine does not have, for a secret that the machine defines as a `string`, and for an empty path.
A machine that only reads the name with `sauce.read` cannot check the type.

```nix
sauce.templates.asterisk-trunk = {
  owner = "asterisk";
  content = ''
    host=${config.sauce.item "asterisk/trunk" [ "host" ]}
    port=${config.sauce.item "asterisk/trunk" [ "port" ]}
    secret=${config.sauce.item "asterisk/trunk" [ "pin" ]}
    allow=${config.sauce.item "asterisk/trunk" [ "codecs" 0 ]}
  '';
};
```

A string item goes in as its bytes, a number and a boolean in their JSON spelling, and a list or a map as JSON.
`sauce-install` reads the path from the template text, and it parses the JSON of a secret only when a template reads an item of it.
It still makes one pass over the template, so a value that holds a placeholder pulls in nothing.
Only the item placeholder needs a new `sauce-install`, and a machine gets that from the same `flake.lock` as the template that uses it.

`sauce set` of a list or a map reads JSON from stdin, and `sauce` stores it in the one spelling.
On a terminal it stops and names `sauce edit`, because a hidden prompt takes one line.
`sauce get` shows the type, and `--print` and `--copy` give the stored bytes.

### A string

A secret with no `type` is a `string`, and every secret of today is one.

```nix
sauce.secrets."asterisk/ari-password" = { };
sauce.secrets."asterisk/env".maxLength = 1020;
```

`value` holds the bytes of the string.
The bound is `maxLength` when the declaration has one, else the longest value that the generator or `once` can make, else none, and then the value takes the smallest step that holds it.
The file on the host holds the same bytes.
A string has no items, so a template takes it whole, with `config.sauce.placeholder`.
`sauce set` takes it from a hidden prompt, or from stdin.
In the edit buffer it is one line, or a block when it has newlines.
It is in double quotes when neither form gives back the same string.

```yaml
asterisk/ari-password: example-password

asterisk/env: |
  SIP_USER=1001
  SIP_REALM=sip.example.com
```

### A list

```nix
sauce.secrets."asterisk/allowed".type = "list";
```

`value` holds `[1001,1002]`, which is 11 bytes of JSON.
It has no `maxLength`, so it declares no bound, and those 11 bytes take the 256-byte step.
The file on the host holds `[1001,1002]`.
`config.sauce.item "asterisk/allowed" [ 0 ]` puts `1001` in a template.
`sauce set asterisk/allowed` reads JSON from stdin, such as `[1001, 1002]`.
In the edit buffer each item comes after `- `, and an empty list is `[]`.

```yaml
asterisk/allowed:
  - 1001
  - 1002
```

### A map

```nix
sauce.secrets."asterisk/trunk" = {
  type = "map";
  maxLength = 1020;
};
```

`value` holds this JSON, which is 76 bytes.

```json
{"codecs":["opus","g722"],"host":"sip.example.com","pin":"0042","port":5060}
```

The bound is 1020 bytes of that JSON, so the secret takes the 1 KiB step.
The file on the host holds the same JSON.
`config.sauce.item "asterisk/trunk" [ "pin" ]` puts `0042` in a template, `[ "port" ]` puts `5060`, and `[ "codecs" ]` puts `["opus","g722"]`.
`sauce set asterisk/trunk` reads JSON from stdin.
In the edit buffer each item comes after its key and a `:`, and an empty map is `{}`.
An item that is a list or a map takes the lines below its key, as `codecs` does.

```yaml
asterisk/trunk:
  codecs:
    - opus
    - g722
  host: sip.example.com
  pin: "0042"
  port: 5060
```

### A schema for each secret

Not built yet, and this part only keeps the place for it.
A list or a map can be a whole document, such as a JSON list of people for kanidm.
A secret may later declare `schema`, a JSON Schema for its value, in the declaration and the manifest, as it declares `type`, and never in a `.sauce.yaml` file.
`sauce` would then check a value against it before a write, as it checks the type.
How the edit buffer hands a schema to an editor is left open.
A YAML language server reads `pw: 8080` as a number and an empty entry as null, where the buffer reads a string and no value, so that comes with the schema work and its own rules.

## Making and changing secrets

`sauce generate` looks at what your hosts declare and creates every secret that does not exist yet.
It evaluates your config and never builds it.

This makes work with a coding agent simple.
The agent adds the declaration on a branch.
You check the branch out and run `sauce generate`.
The agent never sees a secret and never runs `sauce`.

`sauce rotate 'kanidm/*'` makes new values for every matching secret that has a `generator`, and for every matching secret whose issuer has a provider that makes tokens.
It skips secrets with `once` and secrets you brought yourself.
A pattern lists the secrets and asks once with `[y/N]`; with no terminal it refuses unless `--yes` is given.
An exact name is the intent, so `sauce rotate <name>` asks nothing.

`sauce set <name>` takes a value from a hidden prompt on a terminal, or from stdin.
`sauce edit 'asterisk/*'` opens the matching secrets in one `$EDITOR` buffer, as "Editing in one buffer" says.
`sauce rename` moves a secret and tells you which lines of Nix still use the old name.
`sauce remove <name>` deletes the file of a secret that no machine declares anymore, so the declaration goes first.

`sauce import config/voice.sops.yaml config/voice.import.json` moves values out of a sops file.
The mapping file is a JSON object from each top-level key of the sops file to the name of a secret, such as `{ "voice_turn": "voice/turn" }`, so the mapping is readable in the PR that adds it.
`sauce` runs `sops decrypt` from your PATH, so sops opens the file with your sops key, age or GPG, and the value reaches `sauce` through a pipe.
`sauce` hides the messages of sops, because they can quote a value, so a failure shows only the exit status of sops.
Both the output and the messages of `sops decrypt` can hold the values of the file, so do not run it on a terminal that others see or that keeps a log.
Each value is a top-level string, and `sauce` keeps its bytes exactly, with no trim.
It writes each mapped secret for the readers of its declaration, and it checks every mapped key before it writes any file.
It never overwrites a `.sauce.yaml` file, and it says that it did not compare the value of a secret that it skips.
It writes every new file next to its place before it puts the first one in place, so a failed write puts no secret in place.
Then it puts the files in place one at a time, and that is not a transaction.
When one fails, the secrets that `sauce` listed as imported keep their file, and a second import skips them and does not compare their values.
`--dry-run` runs the same checks, lists what `sauce` would write, and writes nothing.
It sends no request to a provider, also for a secret with an issuer, as "Issuers" says.

You can always store a value that you have: `sauce` warns about an unusual value and saves it.
`sauce set`, `sauce edit` and `sauce import` warn about a value whose shape differs from its declaration: a value longer than its declared bound, a prefix, an encoding or a length that differs from what the `generator` or `once` makes, an address that a `url` role does not take, or a token of another form than its plugin takes.
The warning about the bound names the bound and `maxLength`, the option that declares a larger one, and the value takes the step that holds it; when that step is larger than the step of the bound, the warning adds that its file shows a larger size than declared.
On a terminal, `sauce set` prints `! the value of ntfy/token does not start with "tk_", the prefix of its declaration` and asks `? Save it anyway? [y/N]`, and n asks for the value again.
`sauce edit` prints each warning with its line and asks the same question, and n opens the buffer again with the warnings as `# error:` lines.
With no terminal, `sauce set` with a value from stdin, `sauce edit` and `sauce import` print the warning on stderr and save the value.
A value of an unusual shape never goes to a provider, so `sauce set` sends no check for it.

The refusals that stay are an empty value, a key pair, which `sauce generate` makes with its public key, a password that its derived secret cannot hash, and a value longer than the 65,532 bytes that the largest step holds.

`sauce generate`, `rotate`, `set`, `edit` and `import` refuse a secret when a folder between the root of the flake and its `.sauce.yaml` file is a symbolic link, because the write would land where the link points.

`sauce` takes no lock, so overlapping commands can overwrite each other, and git is the record.
A key pair and its `.pub` file change together, and when one rename fails, `sauce` puts back every file that it already replaced.

## Derived secrets

Some services keep only a hash of each password, such as Radicale with an htpasswd file.
A secret with `derive` holds those hashes, and `sauce` makes them from the secrets that hold the passwords.

```nix
sauce.secrets."radicale/luc" = { };
sauce.secrets."radicale/htpasswd" = {
  owner = "radicale";
  derive = {
    scheme = "bcrypt";
    htpasswd = { luc = "radicale/luc"; };
  };
};
```

`htpasswd` gives the secret that holds the password of each user.
The value is one `user:hash` line for each user whose password has a value, in the order of the user names.
A user is visible ASCII with no `:`, and does not start with `#`, because Radicale splits a line at its first `:` and skips a line that starts with `#`.
`scheme` names the hash, and `bcrypt` is the only one now.
`$y$` crypt and argon2id can come later as other values of `scheme`, with no other change to the declaration or to the file format.

`bcrypt` writes `$2b$` hashes at cost 10 with the `bcrypt` crate, as `htpasswd -nBC 10` does.
Radicale checks the hash at each request, so a higher cost slows each sync.
bcrypt reads only the first 72 bytes of a password, so `sauce` refuses a password that is longer, and one with a NUL byte.
A password is a secret that you bring yourself, or one with a `generator` or `once`.
Every command that reads the manifests refuses a password with an issuer, a key pair, a derived secret, and a generator that makes values longer than 72 bytes.

`sauce` writes the derived secret in the same write as each password that it reads, with `sauce set`, `sauce edit`, `sauce rotate` and `sauce generate`, so git never holds a password and a hash that disagree.
It hashes only the passwords that changed, and keeps the line of every other user byte for byte, because a new salt changes the file when no password changed.
A password set again with the same bytes keeps its line, because `sauce` checks the old line against the value first, so the derived secret keeps its file.
A kept line is a value that a former reader knows, so the derived secret keeps `revoke` when it had it or when a reader left, as an encryption again of the same value does, and only a file with no kept line clears it.
A user gets a line when its password gets a value.
`sauce generate` makes the derived secret when one of its passwords has a value and it has no file.
It also opens each derived secret with the key of an admin, and compares the declaration in its facts with the declaration of now.
After a change, it checks each line that it keeps against its password, writes a line for a new user, and drops the line of a user that the declaration no longer has.
With no change it writes nothing, so a second `sauce generate` changes no file.
`sauce generate --dry-run` opens no file, so it lists each derived secret with a file and no new password as `○ Unchecked`, and never says that no file changes.

The bound is the sum of the lines, each one the user, a `:`, 60 bytes of hash and a newline.
So the padding step follows the users of the declaration, and never the passwords.
A `maxLength` must hold that sum.

`sauce set` and `sauce import` of the derived secret store the value as it is given, with a warning that `sauce generate` or the next change of a password that it reads writes it again.
The file then has no digest of the declaration, so `sauce status` names it, as below.
That write checks no line of such a file against a password, because a line can name any bcrypt cost, and it hashes every line again from its password.
`sauce edit` and `sauce rotate` of the derived secret stop with an error that names a password.
`sauce rotate` of a pattern skips it, and `sauce edit` of a pattern leaves it out of the buffer.
`sauce import` takes a password that a derived secret reads while that derived secret has no file, and `sauce generate` makes the derived secret after it.
It refuses the password when the derived secret has a file, because it never writes that file, and `sauce set` writes them together.
`sauce list` shows `bcrypt htpasswd` in MADE BY, and `sauce status` names a derived secret whose declaration changed, and one whose file `sauce set` or `sauce import` wrote with no digest of its declaration, with `sauce generate` as the fix.

## Issuers

A token that a provider issues, such as a GitHub token, can say what it is and what it needs.

```nix
sauce.secrets."github/pat".issuer = {
  type = "github-pat";
  account = "v3xlabs";
  repositories = [ "teapot" ];
  permissions = { contents = "read"; issues = "write"; pull_requests = "write"; };
  days = 90;
};
```

`type` names the plugin, and `days` is the lifetime of the token.
Every other key belongs to the plugin, and `sauce` passes it on as JSON, so a new plugin needs no change to the NixOS option.
The evaluation refuses `issuer` next to `generator` or `once`, because `sauce` does not make the value.

A plugin is a type that implements the `Plugin` trait in `crates/sauce/src/issuer/mod.rs`, with one entry in the list of built-in plugins in that file.
A small plugin is one file in `crates/sauce/src/issuer/plugins/`, such as `github_pat.rs`.
Cloudflare and OpenRouter have a folder each with three files, `mod.rs` for the plugin, `api.rs` for the requests and replies of the provider, and `settings.rs` for the keys of the declaration.
The HTTP client, the references between secrets, and the reply types are shared modules in `issuer/`.
`type`, `brand`, `describe` and `inspect` have no default.
Every other hook has one for a plugin that does not support it: a query answers `None` or an empty list, and `plan` says that the token needs a new one.
A hook that makes a request panics by default, because `sauce` calls it only after the matching query says that the plugin supports it, except `can_roll` and `roll`, which say that the provider cannot roll.

These hooks make no request:

- `describe` says what the token is and lists the steps that make it by hand, or refuses a declaration that the plugin cannot use.
- `inspect` refuses a value whose shape is not a token of that type.
- `expires` reads the expiry from the value, as a JWT says it.
- `reads` lists the keys of the declaration where the plugin reads the value of another secret.
- `host` gives the one host that a check goes to, and `base` the base address that one credential serves, which is the host unless the plugin says otherwise. A plugin with no `host` has no check.
- `credential` names the credential in the words of the provider, for a plugin that makes tokens by API.
- `link` builds the address of a page where a person authorizes the token, and a plugin with a link has a `host`.
- `plan` says whether a changed declaration reaches the token in place or needs a new token.
- `check_url` gives the request that asks an address what answers there, for a provider that the user hosts, and does not send it.
- `keys_page` and `no_reference` word the errors about a token whose record has no `ref`.

These hooks make a request, and `sauce` calls them only when it may use the network:

- `check` asks the provider whether it takes the value, and gives the expiry when the provider says it. Only a plugin with a `host` is asked.
- `can_roll` asks the server whether it can give a token a new value in place, with no credential.
- `make`, `roll`, `update` and `revoke` take a credential, as "Making, updating and revoking a token" says. `make` has the provider make the token, `roll` gives it a new value in place, `update` changes it in place to a changed declaration and keeps its value, and `revoke` ends it for good. `update` is called only when `plan` says in place.
- `redeem` turns the code that the page of a `link` shows into the token.

Every command that reads the manifests asks `describe` of each declaration, so a declaration that the plugin cannot use stops the command before it writes anything.

On a terminal, `sauce set github/pat` prints what the token is and the steps right before it asks for the value, and then asks before it sends the value to GitHub, and Enter sends it.

```
$ sauce set github/pat
github/pat  fine-grained GitHub token, v3xlabs, 90 days
Manual steps:
  1. Open https://github.com/settings/personal-access-tokens/new?name=github%2Fpat&target_name=v3xlabs&expires_in=90&contents=read&issues=write&pull_requests=write
  2. Under Repository access, choose Only select repositories, and pick teapot.
  3. Generate the token and copy it.
? Paste token for github/pat:
? Check github/pat at api.github.com? It sends 1 request: token check. [Y/n]
→ Checking github/pat at api.github.com… done
✓ Saved github/pat (v1, expires 2027-02-22)
```

It checks the shape of the value first, and then, after the question, the value with the provider.
A value whose shape is wrong gets a warning and `? Save it anyway? [y/N]`, and it never leaves the machine, so a yes saves it with no check.
The table below says, for each plugin, the shape that it takes with no warning, and the refusals of a value in it are such warnings.
A no to the check saves the value with no check, as a token set with no terminal.
A provider that refuses the value stops `sauce set`, and so does a request that fails, and no file changes.
The expiry is the first date of `--expires`, the provider, the token itself, a certificate in the value, and `days` after the `--issued` date or after today.
The same token set again with no date from `--expires` or the provider keeps the expiry it had, also one from `sauce expire`, because the provider did not renew it.
The facts keep the type and a digest of the declaration, as `docs/spec/format.md` says, and the `ref` of the token when the provider names it in a reply to `make` or `check`.
`sauce status` names a token whose declaration changed after it was set, and a value that was set before its secret had an issuer.
`sauce get` says which issuer the token was set for, and `sauce list` shows the type in MADE BY.
`sauce edit` opens a secret with an issuer in the buffer and warns about a new value by the shape of its token with no network, as "Editing in one buffer" says.
`sauce import` writes a secret with an issuer as a token set by hand with no check: the facts keep the record of the declaration with no `ref` and the expiry from the token, a certificate or `days`, and it sends nothing.
So `sauce update` and `sauce revoke` stop at the record with no `ref`, as for any token set with no check, and `sauce rotate` makes a new token.
An edit of a value whose secret no longer has an issuer drops the old record.

| Type | Token | What `sauce` does |
|---|---|---|
| `github-pat` | A fine-grained GitHub personal access token | `sauce set` prints a link to the token page with the name, the description, the account, the expiry and the permissions filled in, and names the repositories to pick, because the link cannot select them. Takes a value that starts with `github_pat_`. `days` is required, from 1 to 366, because GitHub gives a link with no expiry 30 days. `check` sends `GET https://api.github.com/user`, where 401 means the token does not work, and the header `GitHub-Authentication-Token-Expiration` gives the expiry. GitHub makes no token by API, so `update` plans a new token, and `rotate` and `revoke` refuse it. |
| `home-assistant-token` | A long-lived access token of Home Assistant | Needs `url = { secret = "<name>"; }`, the secret that holds the address of Home Assistant. Prints the Security tab of the profile at that address, built from its scheme, host, port and path with no query or fragment, and the steps Long-lived access tokens, Create token, with the name of the secret and the date of today as the name of the token, because Home Assistant refuses a name that another token of the user has, so a new token can come while the old one still works. Takes an HS256 JWT, and reads the expiry from its `exp` claim with no network and no check of the signature, and refuses an `exp` after the year 9999, which the facts cannot hold. `days` can only be 3650, the lifetime that the profile page gives. |
| `npm-token` | A granular npm access token | `sauce set` prints the `npm login` line and the `npm token create` line, both with `--registry=https://registry.npmjs.org/`, so a registry in the npm config cannot receive the password. The second has the name, every package, the permission and the expiry, and it sets `packages-all`, `orgs-permission`, `cidr` and `bypass-2fa` to their defaults, so an `.npmrc` cannot add them to the token. No flag clears `scopes` and `orgs`, so a step says to use a folder with no `.npmrc` and to check `~/.npmrc`. The steps end with entering the password and completing npm's two-factor challenge. `packages`, which needs one package at least and at most 50, because npm gives a token no more packages and scopes, `permission`, which is `read-only` or `read-write`, and `days` are required, and `days` is at most 90 for `read-write`, because npm gives a token with write access no more. A package, or a secret name, of `null` or `false` is refused, because npm reads those words as null, in quotes or not. Takes a value that starts with `npm_`. |
| `crates-io-token` | A crates.io API token | `sauce set` prints the steps of the token page with the name, the expiry, the scopes to tick and the crates to add as patterns, and has no link that fills them. `scopes` is required, and `sauce` refuses a scope that the token page does not offer. `crates` is every crate when it is not set, and each pattern is `*` or a crate name of at most 64 characters that starts with a letter, with one `*` at its end if you like. With no `days` the steps choose No expiration. Takes a value that is `cio` and 32 letters or digits. |
| `telegram-bot-token` | A Telegram bot token | `sauce set` explains how @BotFather gives the token: `/mybots` shows the token that a bot has, `/newbot` makes a bot, and `/token` replaces the token of a bot, which ends the old one, and the steps say so before that step. It takes no key and no `days`, because the token does not expire. Takes a value that is the id of the bot below 2^54, a colon, and a secret, in at most 80 bytes. |
| `discord-bot-token` | A Discord bot token | `sauce set` explains the Developer Portal page of the application. It says to enter the current token if you have it, that Discord shows a token only when it resets the token, and that a reset ends the old token, so a running bot fails until the next deploy. It prints the install URL `https://discord.com/oauth2/authorize?client_id=<id>&scope=bot&permissions=<n>` when `permissions` is set, and it refuses `permissions = null`. `application`, the id of the application as a string from 1 to 2^64-1, is required. It takes no `days`, because the token does not expire. Takes a value of visible ASCII only, because a copy of the `Bot ` header is not a token. |
| `cloudflare-token` | A Cloudflare user API token for zones | `sauce set` offers to make the token with a Cloudflare API token with the API Tokens Edit permission, else prints a link to the dashboard page with the name and the permissions filled in, and names the zones, the IP ranges and the end date to pick. Takes a value that starts with `cfut_`, or one of 40 characters from before 2026. `check` sends `GET https://api.cloudflare.com/client/v4/user/tokens/verify`, which gives the status, the expiry and the ID of the token. `make` sends `POST /user/tokens`, `update` sends `PUT /user/tokens/<id>`, and `revoke` sends `DELETE /user/tokens/<id>`, with the permission groups that `GET /user/tokens/permission_groups` names. |
| `mattermost-token` | A personal access token of Mattermost, of a bot or of the user of the credential | Needs `url = { secret = "<name>"; }`, the address of the server, and takes `credential = { secret = "<name>"; }` for the personal access token of a System Admin and `bot`, the username of the bot. `sauce set` of the address asks `GET <url>/api/v4/system/ping`, which needs no login, and prints the version in `X-Version-Id`. `sauce set` offers to make the token, else names the steps under Integrations, Bot Accounts, or under Profile, Security, Personal Access Tokens with no `bot`, and the description `<name> <YYYY-MM-DD>`. Takes 26 characters of `a-z` and `0-9`. `check` sends `GET /api/v4/users/me`. `make` finds the bot with `GET /api/v4/users/username/<bot>`, refuses a user whose `is_bot` is not true, and sends `POST /api/v4/users/<id>/tokens`, which answers 200 in Mattermost 11.10.1, with `expires_at` from server 11.9 on. `rotate` sends `POST /api/v4/users/tokens/rotate` from server 11.10 on, which keeps the ID and ends the old value at once, and else makes a new token. `revoke` sends `POST /api/v4/users/tokens/revoke`. The ID of the token is the `ref`. |
| `openrouter-key` | An OpenRouter API key | Takes `credential = { secret = "<name>"; }` for the management key, which OpenRouter calls a management API key, `limit`, a credit limit in USD above 0 and below 1000000 with at most two decimals, `limit_reset`, which is `daily`, `weekly` or `monthly` and needs a `limit`, and `days`, the expiry. `sauce set` offers to make the key with the management key, then with a link, else prints the steps of the keys page with the name, the limit, the reset and the expiry to set. Takes a value that is `sk-or-v1-` and 64 lowercase hex characters. `check` sends `GET https://openrouter.ai/api/v1/key`, where 401 means the key does not work, as does `is_management_key`, because a management key makes no completion request, and the reply gives the expiry and no hash, so a check records no `ref`. `make` sends `POST /keys` with the name, the limit, the reset and `expires_at`, and the hash that the reply gives is the `ref`. `update` sends `PATCH /keys/<hash>` with the name, the limit and the reset, with `null` for a limit and a reset that the declaration leaves out, and it never sends an expiry, so a new `days` plans a new key. `revoke` sends `DELETE /keys/<hash>`. The link is `https://openrouter.ai/auth` with the PKCE challenge, the name as `key_label`, the `limit`, and the `expiration` that is the longest of 1, 7, 30, 90, 180 and 365 days that is not longer than `days`, with a note when that is shorter, and the page has no reset to fill. `POST /auth/keys` turns the code and the verifier into the key, and then `GET /key` with the new key reads its expiry, which is the only date that the facts take for a key from a link. |

`account` is the user or organization that owns the repositories, and with no `account` the token is for your own account.
`description` fills the description of the token, and `permissions` maps each GitHub permission to `read`, `write` or `admin`.
`sauce` knows the permissions of the GitHub docs and the levels that each one takes, and it refuses any other name or level, and an account or a repository name with other characters than GitHub allows.

```nix
sauce.secrets."cloudflare/acme".issuer = {
  type = "cloudflare-token";
  zones = [ "023e105f4ecef8ad9ca31a8372d0c353" ];
  permissions = [ "Zone Read" "DNS Write" ];
  ips = [ "203.0.113.4/32" ];
  days = 90;
};
```

`zones` lists the zone IDs, 32 lowercase hex characters each, because the token that makes tokens cannot list zones by name.
`permissions` lists zone permission groups by the names that Cloudflare gives them, words of letters and digits that end in `Read`, `Write`, `Edit` or `Purge`, and the link turns each name into its short key, such as `dns` and `edit` for `DNS Write`.
The dashboard drops a key that it does not know with no error, so the steps also say to check the permissions on the page.
`ips` is optional, a list of IP ranges in CIDR notation that the token works from, and `days` is optional, with no expiry when it is absent.

A set `{ secret = "<name>"; }` anywhere inside `issuer` refers to another secret, such as the address of a server that the plugin needs.
`sauce` reads the references from the manifests of all machines, and a plugin names the keys where it reads one, each with a role.
A `url` is the address of the provider, and a `credential` is a token that can make, change or end the token.
A later role, `source`, is a value that the token is made from, and no plugin reads one yet.
Every command that reads the manifests refuses a loop of references, a reference to a secret that no machine declares, and a reference at a key where the plugin reads none.
`sauce generate` lists the secrets to set in an order where each comes after the secrets that it refers to, and among the secrets whose references are all listed it takes the first name.
On a terminal, `sauce generate` then walks through every secret with an issuer that has no value yet, in that order.
Each one gets a header line with its name and what the token is, and one question: `? Create <name> at <host>? It sends 2 requests: permission groups, create. [Y/n]` when its declaration names a credential and its provider has a fixed host, else `? Set up <name>? [Y/n]`.
A yes or Enter runs the same flow as `sauce set <name>`, chain included, and n or the end of the input skips the secret with `○ Skipped <name>`.
The `Create` question is the question of the create action, so `sauce set` does not ask it again, unless a stored input of the token has a warning.
A value or a choice that `sauce set` refuses prints its error and the same `○ Skipped` line, and the walk goes on to the next secret.
Any other error stops the walk, and it names the files that `sauce generate` wrote before it.
With no terminal it asks nothing.
The run ends with one `✓` line of the counts that are not zero, such as `✓ 7 created, 2 saved`, and a `!` line that names the secrets that still have no value, each with its `sauce set` command.
`github-pat` reads no reference, and `home-assistant-token` reads the address of Home Assistant at `url`.

The plugin gets the values of the references in a separate `inputs` object, by key, and the declaration keeps the references, so the digest in the facts changes with a reference and not with a value.
The admin opens each value on the workstation with the admin key, and a machine that reads the token does not read the secrets that it refers to unless it declares them.

`sauce set` of a secret whose references have no value asks for each of them first on a terminal, in the order of `sauce generate`, and checks each one before the next.
The prompt of a reference says which secret needs it, `? homeassistant/url (required by homeassistant/token):`, after the `note` of the reference, so no line explains the order.
With no terminal, it stops at the first secret with no value, because stdin holds one value only.
Each secret of the chain is written when its value is given, so a chain that stops later keeps them, and the error ends with `Saved <files> before it stopped.` in place of `Nothing changed.`.

```nix
sauce.secrets."homeassistant/url".note = "The address of Home Assistant, such as https://home.example.org:8123";
sauce.secrets."homeassistant/token".issuer = {
  type = "home-assistant-token";
  url = { secret = "homeassistant/url"; };
  days = 3650;
};
```

```
$ sauce set homeassistant/token
  The address of Home Assistant, such as https://home.example.org:8123
? homeassistant/url (required by homeassistant/token):
✓ Saved homeassistant/url (v1)
homeassistant/token  Home Assistant token, home.example.org:8123, 3650 days
Manual steps:
  1. Open https://home.example.org:8123/profile/security, the Security tab of your profile.
  2. Under Long-lived access tokens, choose Create token, and name it homeassistant/token 2026-11-24. Home Assistant refuses a name that another of your tokens has.
  3. The old token works until you delete it.
  4. Copy the token. Home Assistant shows it one time only.
? Paste token for homeassistant/token:
✓ Saved homeassistant/token (v1, expires 2035-11-22)
```

A value at a `url` key must be an `https` address with a host, such as `https://home.example.org:8123`, or an `http` address of `localhost` or `127.0.0.1`, because a request there never leaves the machine.
`sauce set`, `sauce edit` and `sauce import` warn about a new value of a secret by the roles in which the declarations read it, and save it.
`sauce set` of a token checks each stored input by its role when it opens it, before the plugin sees it or anything prints it, because the value can be older than the reference.
That failed check stops the command with the name of the secret and the role, and never with the value, so an address saved after a warning reaches no plugin.
Both checks are the shape of the address only, with no network.
Each request of a plugin, `check`, `make`, `update` and `revoke`, gets the inputs too, so a plugin of a self-hosted provider sends the token to the address in its `url` input.
A plugin sends a value to its fixed API host, or to the host of its `url` input after the check of its role, and to no other host.
The HTTP client of `sauce` uses no proxy setting from the environment for any request, because it talks only to those hosts, and a proxy would see a token that goes to a loopback address in plain HTTP.
When that `url` input is not the one that the facts of the token kept, because its key, its secret or its version differs or the facts kept none, `sauce check`, `update`, `revoke` and `rotate` send nothing about the token there until you confirm on a terminal.
They print `! mattermost/url changed from v1 to v2; 127.0.0.1:8065 may not be the server that issued this token.` and ask `? Send and revoke <name> at <host>? [y/N]`, with the verb of the command.
`--yes` does not confirm it, and with no terminal the command refuses; a `sauce check` of a pattern marks the token `not sent` and asks nothing.
`sauce check` opens only the `url` inputs and the token, and never a credential.
When a plugin can ask an address what answers there, `sauce set` of a secret that it reads as its `url` asks `? Check mattermost/url at 127.0.0.1:8065? It sends 1 request: ping. [Y/n]` on a terminal, sends that request after a yes, and the saved line says what answered, such as `✓ Saved mattermost/url (v1, Mattermost 11.10.0)`.
The request carries the address only, and a failed one stops `sauce set` before the write.

The facts of a token keep the name and the version of each `url` input at its write, as `input` in `docs/spec/format.md`.
A new credential leaves the tokens that the old one made as they are, so its version is not kept.
When the version of a `url` input changes, `sauce status` names the token, because it may belong to the old address, and the next `sauce set` of the token clears the mark.
A reference to another secret than the one in the facts is a changed declaration, which `sauce status` names as such, and no version of the two secrets is compared.
`sauce set` of the same token keeps the `ref` of its record only when the `url` inputs are the ones that the record kept, with or without the network, so a ref never moves to another address.

### Talking to a provider

`sauce` sends a value to a provider only to the API host that the plugin fixes in its code, or to the host of its checked `url` input.
A command that names one secret exactly, such as `sauce check <name>`, `sauce rotate <name>`, `sauce update <name>` or `sauce revoke <name>`, is the intent, so it sends with no question.
`sauce set <name>` is the exception, because you can always store a value with no request: on a terminal it asks one question before each action, a check, a create or a link, and the question names the host and every request that the action sends, such as `? Create notes/mattermost at chat.example.com? It sends 3 requests: version, owner lookup, create. [Y/n]`.
Enter is yes, and no request goes out outside an action that was answered.
When a stored input of the secret, such as its credential or its address, has a shape warning, the question prints that warning first, such as `! the value of mattermost/admin-token is not a Mattermost token; …`, so you decide before it goes out.
With no terminal, and in `sauce import`, nothing goes out.
A pattern with `*` asks once on a terminal before the first request, and with no terminal it refuses unless `--yes` is given.
Every request shows on stderr as one line that stays on the screen, `→ Checking github/pat at api.github.com… done`, which ends in `done`, `rejected` for a token that the provider does not take, `refused` for a reply that says no, or `failed`.
With no terminal `sauce set` sends nothing, because the value comes from stdin, and `sauce import` never sends anything.
A request follows no redirect and stops after 30 seconds.
An error about a reply names the request, the status and what is wrong with the reply, such as a missing field, and never text or a value from the reply, because that text can quote the token or the credential.
A reply with a 4xx status is a refusal that changed nothing, and a 5xx status or a lost reply to a request that makes, changes or ends a token leaves the outcome unknown, so `sauce` never says `Nothing changed.` after one.
`list`, `status` and `get` never use the network, `sauce generate` uses it only in the `sauce set` that it offers on a terminal, and `sauce-install` never runs a plugin.

`sauce check` asks the provider of each secret with an issuer whether it takes the value, and writes no file.
A name or a pattern with `*`, such as `sauce check 'github/*'`, picks the secrets, and with neither it takes them all.
A pattern lists the hosts and asks once, no by default, so Enter sends nothing, and then prints one row for each token.

```
$ sauce check
  2 tokens go to api.github.com
? Send them to check them? [y/N] y
✓ github/pat  api.github.com  works, expires 2027-02-22
  the file says 2027-02-23; run sauce expire github/pat 2027-02-22
✗ github/ci   api.github.com  rejected
error: 1 of 2 tokens did not pass the check
hint: run sauce set github/ci
```

A secret with no file, a value of the wrong shape, a refused value and a failed request each count as a secret that did not pass, and the exit status is 1 when one did not.

### Making, updating and revoking a token

A provider that makes tokens by API needs a credential: a token or key that can make, change and revoke tokens.
Each plugin names it in the words of its provider.
`cloudflare-token` needs a Cloudflare API token with the API Tokens Edit permission, which only the Create additional tokens template gives, as "Create tokens via API" of the Cloudflare docs says.
`mattermost-token` needs a personal access token of a Mattermost System Admin, as "Personal access tokens" of the Mattermost docs says.
`openrouter-key` needs an OpenRouter management key with Read/write access, as "Management API Keys" of the OpenRouter docs says, because a key of the Read only access level gets `403` for every request that creates, changes or deletes a key.
`sauce` asks for the credential at a hidden prompt each time that it needs one, sends it to the API host of the plugin only, and keeps no copy.
Three dim lines say what the credential must be, where to make one, and where it goes, and the prompt names it in the words of the provider and says what Enter does.

```
  Create at api.cloudflare.com with an API Tokens Edit token (template: "Create additional tokens").
  Make one at https://dash.cloudflare.com/profile/api-tokens
  Sent only to api.cloudflare.com, not saved.
? Cloudflare API token (Enter for manual steps):
```

An empty answer, the end of the input and no terminal give no credential.
For `sauce revoke`, `update` and `rotate`, Enter cancels with `○ Cancelled. Nothing was sent.`, and no terminal is an error.

A declaration can name the secret that holds the credential instead, with `credential = { secret = "<name>"; }`.
The plugin reads it as an input of the role `credential`, so `sauce set` asks for that secret first in the chain when it has no value.
`sauce set`, `rotate`, `update` and `revoke` open it with the key of the admin, send it to the API host of the plugin only, and do not ask for it.
A machine reads the credential only when it declares that secret itself.

```nix
sauce.secrets."cloudflare/api-tokens-edit".note = "A Cloudflare API token with the API Tokens Edit permission, from the Create additional tokens template";
sauce.secrets."cloudflare/acme".issuer = {
  type = "cloudflare-token";
  credential = { secret = "cloudflare/api-tokens-edit"; };
  zones = [ "023e105f4ecef8ad9ca31a8372d0c353" ];
  permissions = [ "Zone Read" "DNS Write" ];
  days = 90;
};
```

On a terminal, `sauce set cloudflare/acme` prints the header line, asks before the request, then asks for the credential.

```
$ sauce set cloudflare/acme
cloudflare/acme  Cloudflare token, 1 zone, Zone Read and DNS Write, 90 days
? Create cloudflare/acme at api.cloudflare.com? It sends 2 requests: permission groups, create. [Y/n]
  Create at api.cloudflare.com with an API Tokens Edit token (template: "Create additional tokens").
  Make one at https://dash.cloudflare.com/profile/api-tokens
  Sent only to api.cloudflare.com, not saved.
? Cloudflare API token (Enter for manual steps):
→ Creating cloudflare/acme at api.cloudflare.com… done
✓ Saved cloudflare/acme (v1, expires 2027-02-22)
```

It asks that question first, and a no leads to the link or the steps.
With a declared credential it asks only that question and makes the token.
After a pasted credential, the provider makes the token, and the facts keep today as `issued`, its expiry, and its ID as the `ref`.
After Enter, `sauce` prints `Manual steps:` with the steps, right before `? Paste token for cloudflare/acme:`, and checks the pasted token as for any issuer, so the check also records the ID.

A plugin with a link asks a question after that Enter: `? Create openrouter/acme with a link from openrouter.ai? It sends 2 requests: code exchange, expiry read. [Y/n]`.
Its credential prompt says so, `(Enter for the link)`, and a no to the link leads to the steps.
After a yes, `sauce` prints a link to a page of the provider, where you authorize the key and the page shows a code, and it asks for the code at a hidden prompt, `? Code from openrouter.ai (Enter for manual steps):`, where an empty answer, the end of the input and no terminal skip the link.
The link carries the S256 challenge of a PKCE verifier that `sauce` makes from the random generator of the system, and the verifier stays in memory and goes to the provider only with the code.
The provider turns the code and the verifier into the key, and the facts keep today as `issued`.
The expiry in the facts is the one that `GET /key` reports for the new key, because the person can change the expiry on the page, and it is none when the provider reports none, and never the lifetime from `days`.
After the key is made, the saved line names the expiry, or a `!` line says that the read of the expiry failed, and then the facts keep no expiry.
OpenRouter gives no hash of the key with the code, and `GET /key` gives none either, so a key from a link has no `ref`, and `update` and `revoke` refuse it.
Only `make` with a management key and `sauce rotate` give OpenRouter keys a `ref`.

`sauce update <name>` brings the token to a changed declaration with one of two plans that the plugin picks, and prints the plan before any request.
`update in place` changes the token at the provider and keeps its value, so no machine needs a deploy, and then writes the new record with the same version.

```
$ sauce update cloudflare/acme
cloudflare/acme  update in place at api.cloudflare.com (value unchanged)
→ Updating cloudflare/acme at api.cloudflare.com… done
✓ Updated cloudflare/acme at api.cloudflare.com (value unchanged, no deploy needed)
```

The token keeps the exact expiry and the status that the provider has for it.
The lifetime changes when `days` differs from the lifetime that the facts show, from `issued` to `expires`, when the declaration has no `days` and the facts have an expiry, and when it has `days` and the facts have none.
Then the token expires `days` from now, to the second, or has no expiry when the declaration has no `days`, and the facts take today as `issued`.
Facts with an expiry and no `issued`, such as of a token made by hand, show no lifetime to compare, so a declaration with `days` keeps the expiry, and `sauce rotate` gives a token of the new lifetime.
`requires a new token` says why the declaration needs a new value, such as `(mattermost-token cannot update in place)`, with `hint: run sauce set <name>`.
A plugin plans a new token for a changed lifetime when its provider takes the expiry of a token only when it makes the token, and it plans an update in place for everything else that changed.
OpenRouter is such a provider, so a new expiry, or no expiry, is a new key, and a new name, limit or reset changes the key in place.
`--dry-run` prints the plan and `Dry run. Nothing was sent.`, and sends and writes nothing.
A token that matches its declaration gets `✓ <name> is up to date`.
A value with no record, from before its secret had an issuer or from `sauce import`, gets the declaration now as its record after a yes.
A record that names no token, because the value was set with no check, stops `update` and `revoke`, and the error says that a `sauce set` with the check records it.
A provider that names no token in its replies to a check, such as OpenRouter, gives a reason of its own instead, on a dim line, and the hint names the page where you change or delete such a token, with no advice to set it again, because a check cannot record a `ref` there.
For OpenRouter the reason is that it gives no key ID for a key made by a link or pasted by hand, and only a key that `make` or `sauce rotate` made with a management key has a `ref`.

`sauce rotate` of a secret whose provider makes tokens has the provider make a new token, and the old one keeps working, so the machines keep working until the deploy.
After a new token, when the record before it named a token, a hint says that the previous token still works, and gives `sauce revoke <name> --previous` to run after the deploy of the machines that read it; after `sauce revoke` the record names none, so no hint shows.
A plugin whose provider can give a token a new value in place, keeping its ID, does that instead, and then the old value stops working at once, so `sauce rotate` prints `! Rotating in place at <host> invalidates the current token immediately.` before the request and `! notes still has the old value. Deploy notes now.` after it, and `sauce revoke --previous` refuses the earlier value, which has the same ID.
`sauce rotate <name>` asks nothing, because the command names the secret; a pattern asks once for the batch.
A batch runs in the reverse order of the references, so a secret that uses a credential comes before the credential, and a roll of the credential cannot end the value that the batch opened for it.
A roll needs a record of the same declaration, so after a change such as another `bot`, `sauce rotate` makes a new token for the declaration of now, and `sauce revoke <name> --previous` revokes the old one after the deploy.
After the deploy, `sauce revoke <name> --previous` revokes the token of the latest earlier value in git that differs from the value now.
`sauce revoke <name>` revokes the token of the value now.
`sauce revoke <name>` names one secret, so it asks no question, and before the request a `!` line names the machines that read the token and fail until the next rotate and deploy.
`sauce revoke <name>` then writes the same value and version, for the readers and in the padding step of the file, with no `ref` in its record, so no command sends the ID of the revoked token again, and `sauce rotate` makes a new token; `--previous` changes no file.

```
$ sauce revoke cloudflare/acme
! notes uses this token. It fails at api.cloudflare.com until you rotate and deploy.
→ Revoking token 00000000000000000000000000000003 at api.cloudflare.com… done
✓ Revoked cloudflare/acme
hint: get a new value with sauce rotate cloudflare/acme
```
Every command that reads the manifests refuses a secret whose declared `maxLength` cannot hold the longest token that the provider makes, so no made token goes over its declared bound, and a secret with an issuer and no `maxLength` takes any token.
The same commands refuse a `days` whose expiry ends after the year 9999, which a fact cannot write, in the plugins that make tokens by API.
When the write of `sauce set` fails after the provider made a token, `sauce` writes nothing, and the error names the ID of the token, which no file records, so you revoke it on the page of the provider.
`sauce rotate` checks every file, that it can stage a replacement beside it, its facts and its readers before the first request, and then writes each secret right after its own new value, so the secrets before a failure keep their new value.
When it stops, the error names the files that it saved, the secrets that keep their old value, and a token that the provider made or rolled that no file records.
An error before any request ends in `Nothing changed.`, and a failed roll never does, because the provider may have ended the old value already: it says that the current token may already be invalid, where to check it, and that no file was saved.
`sauce set` names a made token that has no ID, such as an OpenRouter key from a link, by its label, which is the name of the secret, and the error says that it has no reference and gives the page where you delete it, `https://openrouter.ai/settings/keys` for OpenRouter.

## Terminal output

Each event is one line that starts with a mark: a green `✓` for something done, a yellow `!` for a warning, a red `✗` for one item of a run that failed, and a dim `○` for a secret that was skipped or has no value.
A question starts with a bold `?` and names the verb, the secret and the host, and for a provider action every request that it sends, with the default in capitals, such as `? Create acme_cloudflare_token at api.cloudflare.com? It sends 2 requests: permission groups, create. [Y/n]`.
A request to a provider is one line on stderr that starts with `→`, says what happens in the present tense, and ends in `done`, `rejected`, `refused` or `failed`, so the line stays on the screen after the reply.
A result says what happened in the past tense, such as `✓ Saved cloudflare/acme (v1, expires 2027-02-22)`, with the details dim in brackets.
No line narrates what `sauce` is about to do.
A command that stops prints one `error:` line in red, with dim lines for detail, and a `hint:` line only when there is a command to run or a page to open.

A secret name is bold, and its folder has the color that `sauce list` gives it.
A link is blue and underlined, and also an OSC 8 hyperlink, which a terminal without them ignores.
The host of a provider, and its type in the MADE BY column of `sauce list`, have the color of the provider, so each line that sends something off the machine shows where it goes.
Each built-in plugin has a fixed color, which reads on a dark and on a light background with a contrast of at least 3 to 1, and no two plugins share one.

| Type | Color | 24-bit | 256 colors |
|---|---|---|---|
| `cloudflare-token` | Cloudflare orange | `#e06d10` | 166 |
| `github-pat` | GitHub purple | `#8250df` | 98 |
| `mattermost-token` | Mattermost blue | `#1c58d9` | 26 |
| `openrouter-key` | teal | `#0e8a7e` | 30 |
| `discord-bot-token` | Discord blurple | `#5865f2` | 63 |
| `home-assistant-token` | Home Assistant blue | `#038fc7` | 31 |
| `telegram-bot-token` | Telegram blue | `#229ed9` | 33 |
| `npm-token` | npm red | `#cb3837` | 167 |
| `crates-io-token` | Rust brown | `#8b5a2b` | 94 |

A terminal with the 16 basic colors shows a host in bold with no color, because green, yellow and red are states and the other basic colors are folder colors, and so does a type that this `sauce` does not know.
`NO_COLOR`, a `TERM` of `dumb` and output that is not a terminal turn every color off, for stdout and stderr each on its own.

## Looking without leaking

`sauce search` is a fuzzy picker over the names of your secrets.
Next to each name it shows which hosts use it, how it is made, when it last changed and when it expires.
It never shows a value, so it is safe on a shared screen.
The names and the hosts are plain text in each file, so `sauce search` lists them with no key.
The other facts are encrypted, so `sauce search`, `sauce get`, `sauce status` and `sauce list` need your private key to show them.

`sauce get <name>` prints the same facts for one secret.
You get the value only when you ask for it, with `--copy`, `--print` or `--exec`.

`sauce status` lists what needs attention.
That is tokens that have expired or are about to, secrets that are declared but not created, and secrets that no host uses any more.
Each row has three columns: the secret after its mark, what is wrong in a few words, and the command that fixes it, dim.
Failures come first, then warnings, then the secrets with no value.

```
$ sauce status
✗ github/pat                      expired 3 days ago       sauce set github/pat
! acme_cloudflare_token           declaration changed      sauce update acme_cloudflare_token
! mattermost/admin-token          mattermost/url v1 to v2  sauce set mattermost/admin-token
! voice-channel/cloudflare-token  expires in 11 days       sauce rotate voice-channel/cloudflare-token
○ ddclient/api-token              unset                    sauce set ddclient/api-token
```

The fix of a changed declaration comes from the plan of `sauce update`, from the same function: `sauce update` when the provider changes the token in place, and `sauce set` when the declaration needs a new token, such as a new lifetime of an OpenRouter key.
The fix of an expiry is `sauce rotate` when `sauce` makes the value, with a generator or a provider that makes tokens, and `sauce set` else.

`sauce list`, `sauce get`, `sauce status` and `sauce search` can reuse a private cache of declarations, and check the flake fingerprint, Nix version and settings at the same time.
A changed declaration triggers a new evaluation, and commands that write secrets always evaluate live unless given `--manifest`.

If the bulk evaluation fails, `sauce` evaluates the machines separately and names the ones that failed.
If it cannot list the machines, all commands stop.
`sauce list` and `sauce status` show what they can and exit nonzero.
`sauce status` does not check for unused files or changes to readers until all machines evaluate.
`sauce search` can find known secrets, and `sauce get` can show a known secret.
A secret with no visible definition may be on a failed machine.
`sauce` never saves a partial manifest, so each read repeats the evaluations while a machine is broken.
On a flake with nine machines and one failure, this took about 3.6 seconds per read.
Commands that write stop before changing any files, because a failed machine could be a reader of any secret.

## Editing in one buffer

`sauce edit` with a pattern opens every matching secret in one buffer, in one run of `$EDITOR`.

The first build of this buffer holds `string` secrets only.
The list and map forms, the rules for items and the type errors below come with typed values, in the same buffer.

```yaml
# sauce edit 'asterisk/*'

#                            voice
asterisk/allowed:

# Password of the ARI user that the dialplan tools log in with.
# expires 2027-02-10         voice
asterisk/ari-password: example-password

# max 1020 B                 voice
asterisk/env: |
  SIP_USER=1001
  SIP_REALM=sip.example.com

# generated alphanum, 40<48  voice
asterisk/session-key: ExampleSessionKeyNotARealValue0123456789

# max 1020 B                 voice
asterisk/trunk:
  codecs:
    - opus
    - g722
  host: sip.example.com
  pin: "0042"
  port: 5060
```

Each matched secret is one top-level entry, with its name as the key, in the order of the names.
`sauce edit` with an exact name opens the same buffer with one entry, so there is one format for both.
The header is the command line only.
Above each entry is the `note` of its declaration, then one row of cells two spaces apart, as the columns of `sauce list`.
A cell that does not apply is left out.

- `generated` and the recipe, such as `generated alphanum, 40<48`, when the declared `generator` made the stored value, and the recipe alone for a `once`, such as `once base64url, 32 B`.
- `set` when a `generator` or a `once` is declared and the stored value was set by hand.
- `generator changed` when the stored value names a generator that the declaration no longer has.
- The type of the issuer, such as `cloudflare-token`, for a secret with an `issuer`.
- `max N B` when `maxLength` is declared and the row shows no recipe.
- `expires YYYY-MM-DD`, or `expired YYYY-MM-DD` for a past date.
- The machines, joined with `,` as `sauce list` shows them, last on the row and right-aligned to the widest row of the buffer.

A comment is a whole line that starts with `#`, and never sits at the end of a value line or inside a block.
A note gets one comment line for each line, split at every YAML line break, `\n`, `\r\n` as one break and a lone `\r`.
An empty line inside a note is `#` alone, and empty lines at the end of a note are dropped, because a Nix `''` string ends in a newline and an empty comment line at the end helps nobody.
Other control characters in a note or a machine name become U+FFFD, so no note text reaches the YAML.
`sauce` reads no comment, so a changed comment changes nothing.

The buffer is a file of mode 0600, in a folder of mode 0700 in `$XDG_RUNTIME_DIR`.
When the first word of `$EDITOR`, in quotes or not, is `vim` or `nvim`, `sauce` puts `-n -i NONE -c 'set nobackup nowritebackup noundofile'` right after it at every run of the editor, so vim keeps no swap, backup, undo, viminfo or ShaDa file.
A wrapper script and any other editor get no options, so set them up to keep none of these files.
`sauce` removes the folder when the edit ends.
The name of the file ends in `.yaml`, so the editor colours it.

Before the buffer opens, each secret that has a file must have the readers that the machines declare, as for one value today.
Else `sauce edit` stops and names `sauce generate`, so an edit never changes who can read a value.
A new file gets the declared readers.

`sauce edit '*'` is refused, and any other pattern opens the buffer with no question.
A pattern that matches no declared secret stops with an error, and no editor opens.

The declared type decides how `sauce` reads an entry.
Under a `string`, the texts `8080`, `no` and `0042` are strings.

`sauce` writes the buffer itself, in these forms.

- A string is one line.
- A string with newlines is a block with `|`, `|-` or `|+`, so the newline at the end is exact.
  `sauce` writes the block form only for a `string` secret.
- A list has `- ` before each item, and an empty list is `[]`.
- A map has `key: value` for each item, and an empty map is `{}`.
- A string that the forms above cannot hold is in double quotes, with the escapes of JSON.

`sauce` writes a string plain, or as a block, only when the reader gives back the same string.
In every other case it writes the string in double quotes, such as `"a: b"`, `"#x"`, `" x"` and `"\"x\""`.
The rule is the same for a `string` secret, for a string item and for a key of a map.
A string item with a newline is in double quotes with `\n`.

The YAML crate gives `sauce` each scalar with its style, and `sauce` gives a plain item of a list or a map its type by these rules.

- A whole number in the spelling of JSON, such as `5060` or `-7`, is a whole number.
- A number with a leading zero or a `+`, such as `0042` or `+5`, is an error that says to write it in double quotes, so `pin: 0042` never becomes the number 42.
- `true` and `false` are booleans, and no other text is a boolean.
- A decimal number, `null`, `~` and no text are errors.
- All other text is a string.
- A scalar in quotes or in a block is a string, in every place.
- A key of a map is a string in every style, so the key `5060` is the string `5060`.

So `sauce` writes the string items `0042`, `+5`, `1.5` and the empty string as `"0042"`, `"+5"`, `"1.5"` and `""`, and it writes the string item `no` plain.

`sauce` reads the buffer with the YAML crate `saphyr-parser`, and a `.sauce.yaml` file keeps its own reader.
So the buffer accepts YAML that `sauce` does not write.

- A list as `[a, b]` and a map as `{a: b}`, and the items inside follow the rules above.
- Single quotes.
- A `>` block, and a block as an item.
- A plain string on more than one line.
- A comment at the end of a line.

These are errors.

- An anchor and an alias.
- A tag such as `!!str`, because a tag is a second way to give a type, and the declared type decides.
- A second document.
- A key that is a list or a map.

`<<` is a key like any other, with no merge.
`sauce` gives the line number of each error, and you correct the line in the same buffer.

Before the editor opens, `sauce` reads the buffer that it wrote and compares each value with the original.
A value that does not come back byte for byte is left out, with a row that names `sauce set`.
With the double quotes, only a value that is not UTF-8 text is such a value.

A pattern opens a secret with a `generator` or a `once` like any other.
An edit makes it a value that you set, as `sauce set` does, with no `generator` fact, and its row then says `set`.
An unchanged value keeps its file and its `generator` fact.
`sauce rotate` still makes a new value for a secret with a `generator`, because it works from the declaration.
A generated secret with no file yet is left out with a row that names `sauce generate`, and an exact name stops and names it.
A key pair never opens, and `sauce rotate` makes a new one.
Each secret that the buffer leaves out is a row after the last entry, as `sauce status` gives it: `# ○ name  reason  command`, such as `# ○ asterisk/tls-key  key pair  sauce rotate asterisk/tls-key`.
When the buffer leaves out every match, no editor opens, and `sauce edit` prints the rows.

A secret with an `issuer` opens the same way, with a pattern and with its exact name.
Its row names the type of the issuer, such as `cloudflare-token`, and the recorded expiry, and no `max N B`.
A changed value gets a warning when it lacks the prefix, does not have the shape of a token of its issuer, or does not have the shape of a role in which another declaration reads it, as for `sauce set`, and no request goes to the provider.
An unchanged value keeps its file and its issuer record.
A changed value is saved as a token set by hand: its record keeps the type and the digest of the declaration, and names no token at the provider, so `sauce rotate` makes a new token and `sauce revoke` has no token ID to send, and its expiry comes from the value or from `days`, never from the provider.
The buffer checks no token against an address, so a saved token keeps no input version, and the next `sauce check` or `sauce rotate` asks about its address as for a token that never had a record.
A secret with an issuer and no file yet is left out with a row that names `sauce set`.

A secret that you bring yourself and that has no file yet is an empty entry.
A value there makes the file, with `version` 1 and the `set` date of today.
A list or a map needs a way in that is not argv, shell history or a plain file on disk, and the buffer is that way.

`sauce` accepts each name that it put in the buffer one time, and any other name is an error.
An entry that you remove does not change its secret, and `sauce edit` never deletes a secret.
An empty entry, `name:` or `name: ""`, is no value.
It leaves a secret with no file as it is, and it is an error for a secret that has a value, as an empty value is for `sauce set`.
Under a `string`, any other text is the value as it is written, `null` and `~` included.

`sauce` writes only the secrets that changed.
It compares what it read with the old value, a string by its bytes and a list or a map by its stored JSON.
So another order of keys or another indentation is no change.
A secret that did not change keeps its file byte for byte, and its bound is not checked, so a value that a lowered bound left in place does not stop an edit of another secret.
A changed secret gets `version` plus 1 and the `set` date of today.

`sauce` finds every error before the first write.
An error is text that does not parse, a value of the wrong type, a changed value longer than the largest step holds, or a bad name.
`sauce` then opens the same text again, with one `# error: line N: reason` line for each error at the top, and `# sauce: fix the errors above, or quit to cancel` after them.
It replaces the error lines of the round before, so the line numbers stay correct in each round.
Each error gives a short fixed reason, its line in the buffer that opens, and at most the name of a secret of the buffer.
It never quotes the text of the buffer, so a value that you typed in the wrong place does not reach the error lines.

```yaml
# error: line 7: asterisk/allowed is not a list
# error: line 24: asterisk/trunk has a decimal number at port, write it as a string
# error: line 30: not a secret in this buffer
# sauce: fix the errors above, or quit to cancel
```

No message on the terminal quotes a value.
You leave with no write when the editor exits with an error, or when you save a buffer with errors and change nothing below its error lines since the round before.

A warning is a changed value of an unusual shape, as "Making and changing secrets" says.
With no error left, `sauce edit` prints each warning on stderr as `! line N: reason` and asks `? Save it anyway? [y/N]` on a terminal.
A yes writes the values, and n opens the buffer again with the warnings among the `# error:` lines.
With no terminal it prints the warnings and writes the values.

`sauce` writes the changed secrets one at a time.
Each secret is one file with a `version` of its own, and a write of several files is not one transaction.

## What ends up in git

Each secret is one small text file, and it can live anywhere in your flake.
As with `sopsFile` in sops-nix, you point the secret at its file.

```nix
sauce.secrets."kanidm/oauth2/freshrss".file = ./kanidm/freshrss-oauth.sauce.yaml;
```

If you would rather not write that line for every secret, set a default directory one time.
A secret with no `file` then gets `<name>.sauce.yaml` in that directory.

```nix
sauce.defaultDir = ./secrets;
```

This is what a file looks like.

```yaml
# kanidm/freshrss-oauth.sauce.yaml
sauce: 1
name: kanidm/oauth2/freshrss
commitment: Rz8x1KcQ...
facts: Kq1vT0bW...
value: 3nXw8Jq0...
keys:
  - for: admin
    age: age1...
    wrap:
      - X25519 q7JdK2... 0aVxR9...
  - for: admin
    pgp: 9F2C41D0...
    wrap: wcBMA5x2...
  - for: web
    age: age1...
    wrap:
      - X25519 Lm4tYc... h2PzE1...
```

The layout is borrowed from sops.
`value` is the secret, encrypted one time.
`facts` holds the version, the dates and the other facts of the secret, encrypted with it.
`keys` holds, for each reader, the piece they need to open it, and `for` says whether that reader is you or one of your hosts.
`commitment` makes sure that every reader who opens the file gets the same secret.
Because the name and the readers are in the file itself, `sauce search` finds every `.sauce.yaml` file in your flake without evaluating any Nix.

Three things are different from sops.

The value is padded before it is encrypted.
Sizes come in steps of 256 bytes, 1 KiB, 4 KiB and up, and the step follows what you declared, not what the value turned out to be.
From the outside, an empty value, a short password and a long URL look the same.

Each secret has its own readers.
A secret is encrypted for you and for the hosts that declare it, and for nobody else.
When a host starts or stops using a secret, `sauce generate` adjusts the readers.

The facts of a secret, such as its version and its expiry date, are encrypted too.

A `.sauce.yaml` file is not a sops file, and sops and age cannot open one.
To make up for that, `docs/spec/format.md` describes the format and what it hides, and the repository will carry a second small decrypt tool that shares no code with `sauce`.
You should never depend on `sauce` alone to get your secrets back.

## Keys

`sauce` encrypts to age keys, to GPG keys, or to a mix of both.
Each host has a key of its own, and you have one or more for yourself.
A host key is an age key, or the ed25519 ssh host key of the machine, as in sops-nix.
`sauce` turns an `ssh-ed25519` public key into the `age1...` recipient that `ssh-to-age` prints for it, so the `age1...` keys of sops-nix users keep working.

You list your own keys by type: age recipients in `sauce.adminRecipients.age`, and the fingerprints of GPG keys in `sauce.adminRecipients.pgp`.
A GPG fingerprint is the one of a primary key or of a subkey, so a bare fingerprint from your `.sops.yaml` works as it is.
A primary fingerprint names its certificate, and gpg chooses an encryption key of it.
A subkey fingerprint names that one key, so gpg encrypts to it alone and only that subkey opens the file.
`sauce` takes no `!` suffix, because a subkey fingerprint is already exact.
A fingerprint that is not in the keyring of gpg stops every write with an error that asks you to run `gpg --import`.
A subkey that gpg cannot encrypt to, such as an expired one, stops it with an error that gives the reason of gpg, and says to replace the subkey or, if its whole certificate may read, to check its primary fingerprint and use that.
A certificate with an additional decryption subkey makes gpg write for a second key, and `sauce` refuses that wrap, so a write for it stops with an error.
Post-quantum and plugin keys go in `.age` too, because age tells the kinds apart by their prefix.
Only X25519 age recipients work, and a write refuses a post-quantum or plugin age key, while GPG keys work as below.
A key in the wrong list fails the evaluation, and so does a machine with both lists empty.
`sauce` finds your own age key from the sources that sops reads, and unlike sops, which collects the keys of all its sources, it uses the first source that is set: `--identity` or `SAUCE_IDENTITY`, then `SOPS_AGE_KEY`, `SOPS_AGE_KEY_FILE`, the output of the command in `SOPS_AGE_KEY_CMD`, and the sops key file in `XDG_CONFIG_HOME` or `~/.config`.
An empty `SOPS_AGE_KEY` or `SOPS_AGE_KEY_CMD` counts as not set.
The key stays in memory, and an error names the source and never the key.
A GPG key reads as an admin, never as a host.
`sauce` runs the `gpg` program on your PATH for it, so a key on a smartcard or a YubiKey works through gpg-agent and its pinentry.
`sauce` gives gpg the wrap on a pipe, so a pinentry on the terminal needs `GPG_TTY`, as it does for sops, and a graphical pinentry needs nothing.
Every write wraps a new file key for each reader, so each `sauce generate`, `sauce set`, `sauce edit`, `sauce expire` and `sauce rotate` needs `gpg` and the public key of each GPG reader in the keyring of whoever writes.
To open a file, `sauce` tries your age keys first, and runs gpg only when none of them is a reader and the command needs the file key.
`sauce list` and `sauce status` never run gpg.
A card costs one operation for each file that `sauce` opens with it, so with a touch policy it asks for one touch per file.
When you list both the primary and a subkey fingerprint of one key, the second entry can start another try if the first does not open the file.
Hosts never need gpg, because they read with their age keys.

Post-quantum age keys do not work today.
Moving to them later is a re-encrypt, not a new file format.
One rule applies: the age readers of a single secret move together, because age does not allow post-quantum and classical keys on the same file.

## On the host

This part runs like sops-nix.
At activation, a program called `sauce-install` decrypts the host's secrets with the host's key and writes them to `/run/sauce`, which lives in memory.
That memory is a tmpfs of 16 MiB that never goes to swap, which needs Linux 6.4 or later.
The Nix store holds only the encrypted files.
When a host has no secret left, the next activation removes `/run/sauce` and the files in it.

The host's keys are the age key in `sauce.identityFile` and the ssh keys in `sauce.age.sshKeyPaths`, which holds the ed25519 host keys of openssh by default, and any one of them opens a file.
`sauce-install` turns each ssh key into its age key in memory, as sops-nix does with the code of `ssh-to-age`.
It skips an ssh key that it cannot read or that is not an ed25519 key, with a warning, because sshd makes its keys only after `sauce-install` runs at the first boot.
A key path is a string outside the Nix store with no store context, so the evaluation refuses a Nix path, a store path and a string that refers to the store.
It cannot undo a copy that an interpolation such as `"${./key}"` made before the check, so a key never goes into the flake.
At activation, `sauce-install` uses a key only when it is a regular file of root with no permission for its group and other users, as sshd demands of its host keys.
It follows the path folder by folder, also through links, and refuses it when a folder on the way belongs to a user other than root or is writable for its group or other users, because such a user could point the path at another key of root.
The secrets with `neededForUsers` are installed before NixOS writes `/etc`, so their key must be on the machine before the activation, and not come from `environment.etc`.

If a secret cannot be decrypted, the activation fails.
A deploy tool that rolls back on failure then rolls back.

secret-sauce happily runs alongside sops-nix.
They use separate directories and know nothing of each other, so you can migrate one secret at a time or keep both for good.

## Knowing what a key has seen

Git keeps every old version of every secret.
When a host is compromised or retired, the useful question is what its key could ever read.

`sauce exposure <key>` answers that from the git history.
It lists every secret that was ever encrypted for the key, and splits the list into those `sauce` can rotate for you and those you must replace by hand.

`sauce` also keeps an expiry date where there is one.
You give it with `sauce set --expires`, you change or clear it with `sauce expire <name> <date>` or `sauce expire <name> --clear`, and for a certificate `sauce set`, `sauce edit` and `sauce import` read it from the certificate: the `notAfter` of a PEM X.509 certificate, or of the first certificate of a bundle, unless you give `--expires`.
`sauce` reads a certificate with the `x509-cert` crate, and a value that it cannot decode gives no date.
A known limit: in `der` 0.7, a length inside a malformed certificate that claims more bytes than there are can make one `sauce` command allocate that much and abort, and nothing leaks.
Only someone who can already write secrets can give such a value, and the value is at most 65,532 bytes.
`x509-cert` also refuses a certificate with a `notBefore` or `notAfter` before 1970, so such a certificate gives no date.
`sauce status` warns before the date.

## On macOS

`sauce` runs on Apple Silicon and Intel Macs.
`sauce-install`, the NixOS option and the checks stay on Linux.

`nix shell github:v3xlabs/secret-sauce` gives `sauce` on Apple Silicon.
The nixpkgs of the flake no longer supports Intel Macs, so the flake has no `x86_64-darwin` output and an Intel Mac uses the downloaded binary.

Each release on GitHub carries `sauce-aarch64-apple-darwin` and `sauce-x86_64-apple-darwin`.
Cargo builds them on a macOS runner, and they link only the libraries of `/usr/lib` and `/System`, so they need no Nix.
They are not signed or notarized, so a file that a browser saved needs `chmod +x` and `xattr -d com.apple.quarantine` once.

`sauce edit` keeps its buffer in `$TMPDIR`, the folder of mode 0700 that macOS makes for each user, in place of `$XDG_RUNTIME_DIR`, and checks that folder and the folders above it in the same way.
That folder is on the disk of the Mac and not in memory.
`sauce edit` checks owner and mode bits, not ACLs.

`sauce get --copy` copies with `pbcopy`, as it copies with `wl-copy` or `xclip` on Linux, and does not take the value off the clipboard again.

## What it is not

- Not a home-manager module.
- Not a program that calls service APIs on its own.
- Not nix-darwin ready at first, maybe later.
- Not a forced naming structure or ruleset.
- Not a runner of generator scripts at first, the built-in generators replace the `openssl rand` pipe.

On the second point, `sauce` talks to a provider only for a secret with an `issuer`, only to the API host of its plugin or the checked address of its `url` input, as "Talking to a provider" says.
The plugins that make, change or end a token do it only with a credential that you paste each time, or that a secret named in the declaration holds.
A secret that two of your services share is generated one time and both read it.

## Limits worth knowing

Padding hides a value only inside what you declared.
`length = 29` in a public config tells everybody the length.
Use `min` and `max` when the length should stay private.
A value saved over its declared bound shows a larger size than declared when it takes a larger step, and a value of a secret with no bound shows the smallest step that holds it.

With typed values, the type of a secret and the item paths in a template are plain text in your config.
So everybody learns that `asterisk/trunk` is a map with a `pin`.
A secret that must hide its shape stays a `string` that holds JSON, and then no template reads one item of it.

Anybody who can push to your repository can swap a secret for one they know, or change the key of a host.
`sauce generate` and `sauce set` show every key that is about to gain access to an existing secret and ask before they write.
Read that prompt.

Rotating a secret does not take back what an old key could read.
The old version is still in git, which is why `sauce exposure` exists.

A secret shared by two hosts changes on each host when that host is deployed.
Between the two deploys they disagree.

A password that a derived secret reads is a secret of its own, so each machine that declares it can read it.
Declare it only on a machine that may read it, or accept that the server that checks the hash also holds the password, as it already sees it at each login.

With typed values, a template that reads an item that the list or the map does not have fails the switch on the machine, not the build, and the current secrets stay.
The manifest does not know which items a template reads, so `sauce` cannot find this earlier.

With typed values, after you change the `type` of a secret that has a file, the file keeps the old value until the next write.
When the old value does not fit the new type, `sauce edit` shows an empty entry with a comment, and never a guess at the value.

One buffer of `sauce edit` holds many values, so an editor that keeps undo, swap or yank files outside the buffer folder keeps more of them than with one value.

In the buffer, text after ` #` in a plain value is a comment, so `pw: abc #1` is read as `abc`.
`sauce` writes such a string in double quotes, and you type it in quotes.

The YAML parser keeps copies of the values of the buffer in memory, and `sauce` does not wipe them before the process ends.

An admin with only a GPG key gets one card operation for each file that the buffer opens.

A post-quantum secret with a GPG reader is only as strong as the GPG key.
`sauce status` points those out.

gpg refuses to encrypt to an expired key, so every write of a secret with that GPG reader stops when the key expires, until you extend the key or remove its fingerprint.

A service that owns a secret can make its file larger until the 16 MiB are full, and then the next activation fails and the current secrets stay.

Linux refuses a tmpfs that never goes to swap in an unprivileged user namespace, so secret-sauce does not support containers.

`sauce edit` keeps a value from other users of the machine.
It does not keep a value from your own user, because a program of yours can read the buffer or the memory of `sauce`, as it can with sops.
So the buffer is a plain file in a new folder of mode 0700 under `$XDG_RUNTIME_DIR`, and the editor gets its plain path.
`$XDG_RUNTIME_DIR` must be a canonical absolute folder of the user with mode 0700, and each folder above it must belong to root or the user and be writable by nobody else, so no other user can move the buffer to another place.
`sauce` removes the buffer and then the folder, and a file that the editor itself leaves in the folder stays there until you remove it.

`sauce import` moves each mapped value into memory that it wipes, but the buffers that `serde_json` fills while it parses the output of sops, and the values of the keys that the mapping does not name, are not wiped.

`sauce` checks the folders of a secret for a symbolic link before it writes, so a folder that becomes a link after that check still takes the write where the link points.

## How it is built

`sauce-install` handles templates, unit restarts and `neededForUsers` the way sops-nix does, so they behave the way people already know.

`docs/spec/format.md` comes first, before any code, and gets a security review of its own.
