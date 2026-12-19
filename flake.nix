{
  description = "secret-sauce, a secret manager for NixOS";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      linux = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      darwin = [ "aarch64-darwin" ];
      forSystems = systems: f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      python = pkgs: pkgs.python3.withPackages (ps: [ ps.bech32 ps.cryptography ]);
    in
    {
      nixosModules.default = ./nix/module.nix;

      packages = forSystems (linux ++ darwin) (pkgs: {
        default = self.packages.${pkgs.stdenv.hostPlatform.system}.sauce;
        sauce = pkgs.rustPlatform.buildRustPackage {
          pname = "sauce";
          version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [
            "--package"
            "sauce-cli"
          ];
          doCheck = false;
          postInstall = ''
            mkdir -p $out/share/bash-completion/completions $out/share/zsh/site-functions $out/share/fish/vendor_completions.d
            export PATH="$out/bin:$PATH"
            SAUCE_COMPLETE=bash sauce | sed '/^    local IFS=/a\    if local - 2> /dev/null; then set -f; fi' > $out/share/bash-completion/completions/sauce
            SAUCE_COMPLETE=zsh sauce > $out/share/zsh/site-functions/_sauce
            # zsh autoloads this as a function body, so the first Tab needs this call.
            echo '_clap_dynamic_completer_sauce "$@"' >> $out/share/zsh/site-functions/_sauce
            SAUCE_COMPLETE=fish sauce > $out/share/fish/vendor_completions.d/sauce.fish
          '';
          meta = {
            license = pkgs.lib.licenses.gpl3Only;
            mainProgram = "sauce";
          };
        };
      });

      devShells = forSystems (linux ++ darwin) (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            clippy
            (python pkgs)
            rustc
            rustfmt
          ];
        };
      });

      checks = forSystems linux (
        pkgs:
        let
          cargoCheck =
            name: tools: script:
            pkgs.rustPlatform.buildRustPackage {
              pname = "sauce-${name}";
              version = "0";
              src = self;
              cargoLock.lockFile = ./Cargo.lock;
              nativeBuildInputs = tools;
              doCheck = false;
              buildPhase = ''
                runHook preBuild
                ${script}
                runHook postBuild
              '';
              installPhase = "touch $out";
            };

          # sauce edit accepts /run here only because no other user can write it.
          inRuntime = pkgs.writeShellScript "in-runtime" ''
            exec ${pkgs.util-linux}/bin/unshare -rm ${pkgs.bash}/bin/bash -c '
              set -e
              root=$(mktemp -d)
              mount -t tmpfs -o mode=755 tmpfs "$root"
              mkdir "$root/nix" "$root/proc" "$root/dev" "$root/run"
              mount --rbind /nix "$root/nix"
              mount --rbind /proc "$root/proc"
              mount --rbind /dev "$root/dev"
              mount -t "''${RUN_FS:-ramfs}" -o mode=700 run "$root/run"
              # Mount the build folder after `/run`, or one under `/run` gets hidden.
              mkdir -p "$root$NIX_BUILD_TOP"
              mount --bind "$NIX_BUILD_TOP" "$root$NIX_BUILD_TOP"
              exec ${pkgs.coreutils}/bin/chroot "$root" ${pkgs.bash}/bin/bash -c "cd \"\$1\" && shift && exec \"\$@\"" bash "$PWD" env XDG_RUNTIME_DIR=/run "$@"
            ' bash "$@"
          '';

          inherit (nixpkgs) lib;

          exampleFlake = (import ./example/flake.nix).outputs {
            self = exampleFlake;
            inherit nixpkgs;
            sauce = self;
          };
          example = lib.mapAttrs (_: machine: machine.config) exampleFlake.nixosConfigurations;

          manifest = name: example.${name}.sauce.manifest;
          manifests = pkgs.writeText "manifests.json" (
            builtins.toJSON (lib.mapAttrs (name: _: manifest name) example)
          );
          notesManifests =
            module:
            pkgs.writeText "notes-manifests.json" (
              builtins.toJSON (
                lib.mapAttrs (
                  name: machine:
                  if name == "notes" then
                    (machine.extendModules { modules = [ module ]; }).config.sauce.manifest
                  else
                    manifest name
                ) exampleFlake.nixosConfigurations
              )
            );
          longManifests = notesManifests { sauce.secrets."ddclient/api-token".maxLength = 4096; };
          boundManifests =
            maxLength: notesManifests { sauce.secrets."hedgedoc/db-password".maxLength = maxLength; };
          prefixManifests = pkgs.writeText "prefix-manifests.json" (
            builtins.toJSON (lib.mapAttrs (name: machine: if name == "notes" then
              (machine.extendModules {
                modules = [
                  {
                    sauce.secrets = {
                      "ntfy/token".generator = { encoding = "alphanum"; min = 32; max = 34; prefix = "tk_"; };
                      "ntfy/salt".once = { encoding = "hex"; bytes = 8; prefix = "salt_"; };
                      "ntfy/wide".generator = { encoding = "alphanum"; min = 253; max = 253; prefix = "tk_"; };
                    };
                  }
                ];
              }).config.sauce.manifest
            else manifest name) exampleFlake.nixosConfigurations)
          );
          rawManifests = notesManifests {
            sauce.secrets."duplex/server-key".once = { encoding = "raw"; bytes = 32; };
          };
          wireguardManifests = notesManifests {
            sauce.secrets."wg/home".generator.keypair = "wireguard";
          };
          deriveManifests = notesManifests {
            sauce.secrets = {
              "radicale/luc" = { };
              "radicale/gen".generator = { encoding = "alphanum"; min = 32; max = 32; };
              "radicale/htpasswd".derive = {
                scheme = "bcrypt";
                htpasswd = { luc = "radicale/luc"; gen = "radicale/gen"; };
              };
            };
          };
          certificates =
            pkgs.runCommand "certificates"
              { nativeBuildInputs = [ (pkgs.python3.withPackages (ps: [ ps.cryptography ])) ]; }
              ''
                mkdir $out
                python - <<'EOF'
                import datetime, hashlib, os
                from cryptography import x509
                from cryptography.hazmat.primitives import serialization
                from cryptography.hazmat.primitives.asymmetric import ed25519
                from cryptography.x509.oid import NameOID

                def make(name, not_after):
                    key = ed25519.Ed25519PrivateKey.from_private_bytes(hashlib.sha256(name.encode()).digest())
                    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
                    certificate = (
                        x509.CertificateBuilder()
                        .subject_name(subject)
                        .issuer_name(subject)
                        .public_key(key.public_key())
                        .serial_number(1)
                        .not_valid_before(datetime.datetime(2025, 1, 1))
                        .not_valid_after(not_after)
                        .sign(key, None)
                    )
                    with open(os.path.join(os.environ["out"], name + ".pem"), "wb") as file:
                        file.write(certificate.public_bytes(serialization.Encoding.PEM))

                make("first", datetime.datetime(2031, 3, 4, 12, 30, 45))
                make("second", datetime.datetime(2033, 5, 6, 12, 30, 45))
                make("late", datetime.datetime(2099, 6, 7, 12, 30, 45))
                make("never", datetime.datetime(9999, 12, 31, 23, 59, 59))
                EOF
              '';
          widerManifests = pkgs.writeText "manifests.json" (
            builtins.toJSON (
              lib.mapAttrs (name: _: manifest name) example
              // {
                offsite = manifest "offsite" // {
                  read = (manifest "offsite").read ++ [ "ddclient/api-token" ];
                };
              }
            )
          );
          leftoverManifests = pkgs.writeText "leftover-manifests.json" (
            builtins.toJSON (
              lib.mapAttrs (name: _: manifest name) example
              // {
                notes = manifest "notes" // {
                  secrets = removeAttrs (manifest "notes").secrets [
                    "sso/miniflux"
                    "ddclient/api-token"
                    "hedgedoc/session-secret"
                  ];
                };
              }
            )
          );
          issuerManifestsOf = secret: issuer: notesManifests { sauce.secrets.${secret}.issuer = issuer; };
          issuerManifests = issuerManifestsOf "github/pat";
          pat = {
            type = "github-pat";
            account = "example";
            repositories = [ "notes" ];
            permissions = {
              contents = "read";
              issues = "write";
              pull_requests = "write";
            };
            days = 90;
          };
          homeAssistantManifests = notesManifests {
            sauce.secrets."homeassistant/url".note = "The address of Home Assistant, such as https://home.example.org:8123";
            sauce.secrets."homeassistant/token".issuer = {
              type = "home-assistant-token";
              url.secret = "homeassistant/url";
              days = 3650;
            };
          };
          cloudflareManifests = issuerManifestsOf "cloudflare/acme";
          cloudflare = {
            type = "cloudflare-token";
            zones = [ "023e105f4ecef8ad9ca31a8372d0c353" ];
            permissions = [
              "Zone Read"
              "DNS Write"
            ];
            ips = [ "203.0.113.4/32" ];
            days = 90;
          };
          mattermostManifests = notesManifests {
            sauce.secrets."mattermost/url".note = "The address of the Mattermost server";
            sauce.secrets."mattermost/admin-token".issuer = {
              type = "mattermost-token";
              url.secret = "mattermost/url";
              days = 365;
            };
            sauce.secrets."notes_mattermost_token".issuer = {
              type = "mattermost-token";
              url.secret = "mattermost/url";
              credential.secret = "mattermost/admin-token";
              bot = "notes";
              days = 90;
            };
          };
          openrouterManifests = issuerManifestsOf "openrouter/acme";
          openrouter = {
            type = "openrouter-key";
            limit = 25;
            limit_reset = "monthly";
            days = 90;
          };

          facts = [
            {
              ok = lib.all (name: builtins.toJSON (manifest name) != "") (lib.attrNames example);
              message = "The manifest of every machine of example/ evaluates.";
            }
            {
              ok =
                (manifest "notes").secrets."hedgedoc/db-password".file
                == "example/secrets/hedgedoc/db-password.sauce.yaml";
              message = "A secret with no file gets <name>.sauce.yaml in sauce.defaultDir, relative to the root of the flake.";
            }
            {
              ok = lib.all (name: (manifest "notes").secrets ? ${name}) [
                "sso/hedgedoc"
                "sso/miniflux"
              ];
              message = "Secret names that a loop computes are in the manifest.";
            }
            {
              ok =
                (manifest "offsite").read == [ "restic/password" ]
                && !((manifest "offsite").secrets ? "restic/password")
                && example.offsite.sauce.secrets."restic/password".path == "/run/sauce/restic/password";
              message = "A name in sauce.read has a path on the machine and is read, not defined, in its manifest.";
            }
            {
              ok = (manifest "backup").secrets."backup/ssh-key" == (manifest "offsite").secrets."backup/ssh-key";
              message = "Two machines that import one module give its secret the same definition.";
            }
            {
              ok =
                let
                  evaluates =
                    machine: secrets:
                    (builtins.tryEval (
                      builtins.deepSeq
                        (exampleFlake.nixosConfigurations.${machine}.extendModules {
                          modules = [ { sauce.secrets = secrets; } ];
                        }).config.sauce.manifest
                        true
                    )).success;
                in
                evaluates "notes" { "hedgedoc/db-password".maxLength = 48; }
                && !evaluates "notes" { "hedgedoc/db-password".maxLength = 47; }
                && evaluates "notes" { "hedgedoc/session-secret".maxLength = 43; }
                && !evaluates "notes" { "hedgedoc/session-secret".maxLength = 42; }
                && evaluates "backup" { "backup/ssh-key".maxLength = 387; }
                && !evaluates "backup" { "backup/ssh-key".maxLength = 386; }
                && evaluates "notes" { "wg/home" = { generator.keypair = "wireguard"; maxLength = 44; }; }
                && !evaluates "notes" { "wg/home" = { generator.keypair = "wireguard"; maxLength = 43; }; }
                && evaluates "notes" { "duplex/server-key" = { once = { encoding = "raw"; bytes = 32; }; maxLength = 32; }; }
                && !evaluates "notes" { "duplex/server-key" = { once = { encoding = "raw"; bytes = 32; }; maxLength = 31; }; }
                && evaluates "notes" {
                  "hedgedoc/db-password" = {
                    generator.bytes = 4;
                    maxLength = 1;
                  };
                };
              message = "maxLength next to a generator holds its longest value, max, the encoded length of bytes, the byte count of a raw value, the 387 bytes of an ssh-ed25519 key pair or the 44 characters of a wireguard private key, or the evaluation fails.";
            }
            {
              ok =
                let
                  evaluates =
                    secrets:
                    (builtins.tryEval (
                      builtins.deepSeq
                        (exampleFlake.nixosConfigurations.notes.extendModules {
                          modules = [ { sauce.secrets = secrets; } ];
                        }).config.sauce.manifest
                        true
                    )).success;
                  characters = { encoding = "alphanum"; min = 32; max = 32; prefix = "tk_"; };
                  crowded = { encoding = "alphanum"; min = 3; max = 5; prefix = "tk_"; };
                  roomy = { encoding = "alphanum"; min = 4; max = 5; prefix = "tk_"; };
                  bytes = { encoding = "hex"; bytes = 8; prefix = "tk_"; };
                  utf8 = { encoding = "base64"; bytes = 1; prefix = "é_"; };
                in
                evaluates { "ntfy/token" = { generator = characters; maxLength = 32; }; }
                && !evaluates { "ntfy/token" = { generator = characters; maxLength = 31; }; }
                && evaluates { "ntfy/token" = { once = characters; maxLength = 32; }; }
                && !evaluates { "ntfy/token" = { once = characters; maxLength = 31; }; }
                && evaluates { "ntfy/token" = { generator = bytes; maxLength = 19; }; }
                && !evaluates { "ntfy/token" = { generator = bytes; maxLength = 18; }; }
                && evaluates { "ntfy/token" = { generator = utf8; maxLength = 7; }; }
                && !evaluates { "ntfy/token" = { generator = utf8; maxLength = 6; }; }
                && !evaluates { "ntfy/token" = { generator = crowded; }; }
                && !evaluates { "ntfy/token" = { once = crowded; }; }
                && evaluates { "ntfy/token" = { generator = roomy; }; };
              message = "The prefix of a generator or a once counts toward its longest value, so maxLength holds the prefix and the random part, min and max count the prefix, and the evaluation fails when maxLength is too short or the prefix leaves no random characters.";
            }
            {
              ok =
                let
                  evaluates =
                    recipe:
                    (builtins.tryEval (
                      builtins.deepSeq
                        (exampleFlake.nixosConfigurations.notes.extendModules {
                          modules = [ { sauce.secrets."duplex/server-key".once = recipe; } ];
                        }).config.sauce.manifest
                        true
                    )).success;
                  raw = { encoding = "raw"; bytes = 32; };
                in
                evaluates raw
                && evaluates (raw // { bytes = 65532; })
                && !evaluates (raw // { bytes = 65533; })
                && !evaluates (raw // { prefix = "tk_"; })
                && !evaluates (raw // { prefix = ""; })
                && !evaluates { encoding = "raw"; min = 8; max = 8; }
                && !evaluates { encoding = "raw"; };
              message = "A raw recipe takes bytes of at most 65532 and no min, max or prefix, or the evaluation fails.";
            }
            {
              ok =
                let
                  emitted =
                    modules:
                    let
                      manifest = (exampleFlake.nixosConfigurations.notes.extendModules { inherit modules; }).config.sauce.manifest;
                      result = builtins.tryEval (builtins.deepSeq manifest manifest.adminRecipients);
                    in
                    if result.success then result.value else null;
                  admins = age: pgp: emitted [
                    {
                      sauce.adminRecipients.age = lib.mkForce age;
                      sauce.adminRecipients.pgp = lib.mkForce pgp;
                    }
                  ];
                  keeps = age: pgp: admins age pgp == { inherit age pgp; };
                  age = "age1kv6aj53yzlf5wyu32qnv39wh68apzgkqpv49c0g0zvh5fzpjqcyscym83z";
                  fingerprint = "0123456789ABCDEF0123456789ABCDEF01234567";
                in
                keeps [ age ] [ fingerprint ]
                && keeps [ ] [ fingerprint ]
                && keeps [ "age1pq1abc" "age1yubikey1abc" ] [ ]
                && admins [ fingerprint ] [ ] == null
                && admins [ ] [ age ] == null
                && admins [ ] [ (lib.toLower fingerprint) ] == null
                && admins [ ] [ ] == null
                && emitted [ { sauce.adminRecipients = [ age ]; } ] == null;
              message = "Admin keys go by type in sauce.adminRecipients.age and .pgp, a key in the wrong list, both lists empty or the old flat list fails the evaluation, and post-quantum and plugin keys go in .age.";
            }
            {
              ok =
                let
                  broken = exampleFlake.nixosConfigurations.backup.extendModules {
                    modules = [
                      {
                        sauce.defaultDir = lib.mkForce null;
                        sauce.templates."Backup Env".content = "";
                      }
                    ];
                  };
                  failed = map (check: check.message) (lib.filter (check: !check.assertion) broken.config.assertions);
                in
                lib.all (prefix: lib.any (lib.hasPrefix prefix) failed) [
                  "sauce.secrets.\"backup/ssh-key\" has no file, because it sets no `file`"
                  "sauce.templates.\"Backup Env\" has a name that sauce-install refuses."
                ];
              message = "A secret with no file and no sauce.defaultDir, and a template name that sauce-install refuses, each have a failed assertion.";
            }
            {
              ok =
                let
                  failed =
                    modules:
                    map (check: check.message) (
                      lib.filter (check: !check.assertion)
                        (exampleFlake.nixosConfigurations.backup.extendModules { inherit modules; }).config.assertions
                    );
                  noKey = lib.any (lib.hasPrefix "This machine has no key for sauce-install");
                  sshKeyPaths =
                    modules:
                    let
                      paths = (exampleFlake.nixosConfigurations.notes.extendModules { inherit modules; }).config.sauce.age.sshKeyPaths;
                      result = builtins.tryEval (builtins.deepSeq paths paths);
                    in
                    if result.success then result.value else null;
                  withContext = "${builtins.substring 0 0 "${pkgs.emptyFile}"}/etc/ssh/ssh_host_ed25519_key";
                in
                example.notes.sauce.age.sshKeyPaths == [ "/etc/ssh/ssh_host_ed25519_key" ]
                && example.backup.sauce.age.sshKeyPaths == [ ]
                && noKey (failed [ { sauce.identityFile = lib.mkForce null; } ])
                && !noKey (failed [
                  {
                    sauce.identityFile = lib.mkForce null;
                    sauce.age.sshKeyPaths = [ "/etc/ssh/ssh_host_ed25519_key" ];
                  }
                ])
                && sshKeyPaths [ { services.openssh.hostKeys = [ { path = "/etc/ssh/host-key"; } ]; } ] == [ ]
                && sshKeyPaths [
                  {
                    services.openssh.hostKeys = map (path: { type = "ed25519"; inherit path; }) [
                      "/run/sauce/host-key"
                      "/run/sauce-for-users.d/1/host-key"
                      "/run/sauce-keys/host-key"
                    ];
                  }
                ] == [ "/run/sauce-keys/host-key" ]
                && sshKeyPaths [ { sauce.age.sshKeyPaths = lib.mkForce [ "${pkgs.emptyFile}" ]; } ] == null
                && sshKeyPaths [ { sauce.age.sshKeyPaths = lib.mkForce [ (builtins.unsafeDiscardStringContext "${pkgs.emptyFile}") ]; } ] == null
                && sshKeyPaths [ { sauce.age.sshKeyPaths = lib.mkForce [ ./flake.nix ]; } ] == null
                && sshKeyPaths [ { sauce.age.sshKeyPaths = lib.mkForce [ withContext ]; } ] == null;
              message = "sauce.age.sshKeyPaths holds the ed25519 host key of a machine with openssh, skips a host key with no type and one under a directory of sauce, and is empty on a machine without openssh. A store path, a Nix path or a string with store context there fails the evaluation, and a machine with secrets and neither sauce.identityFile nor a path in sauce.age.sshKeyPaths has a failed assertion.";
            }
            {
              ok =
                let
                  evaluates =
                    identityFile:
                    (builtins.tryEval (
                      builtins.deepSeq
                        (exampleFlake.nixosConfigurations.notes.extendModules {
                          modules = [ { sauce.identityFile = lib.mkForce identityFile; } ];
                        }).config.sauce.identityFile
                        true
                    )).success;
                  withContext = "${builtins.substring 0 0 "${pkgs.emptyFile}"}/var/lib/sauce/host.key";
                in
                evaluates "/var/lib/sauce/host.key"
                && !evaluates ./example/snakeoil/notes.key
                && !evaluates "${./example/snakeoil/notes.key}"
                && !evaluates (builtins.unsafeDiscardStringContext "${pkgs.emptyFile}")
                && !evaluates "${builtins.storeDir}/key"
                && !evaluates withContext;
              message = "sauce.identityFile takes a path on the machine, and a Nix path, a store path with or without context, or a string with store context fails the evaluation.";
            }
            {
              ok =
                let
                  issued =
                    secret:
                    let
                      manifest = (exampleFlake.nixosConfigurations.notes.extendModules {
                        modules = [ { sauce.secrets."github/pat" = secret; } ];
                      }).config.sauce.manifest;
                      result = builtins.tryEval (builtins.deepSeq manifest manifest.secrets."github/pat".issuer);
                    in
                    if result.success then result.value else null;
                in
                issued { issuer = pat; } == pat
                && issued { issuer.type = "github-pat"; } == { type = "github-pat"; }
                && issued { issuer = pat // { days = 0; }; } == null
                && issued {
                  issuer = pat;
                  generator.keypair = "ssh-ed25519";
                } == null
                && issued {
                  issuer = pat;
                  once = {
                    encoding = "hex";
                    bytes = 16;
                  };
                } == null;
              message = "An issuer reaches the manifest as it is declared, with every key of the plugin, and days below 1 or an issuer next to generator or once fails the evaluation.";
            }
          ];
          failed = lib.filter (fact: !fact.ok) facts;
        in
        {
          build = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
          fmt = cargoCheck "fmt" [ pkgs.cargo pkgs.rustfmt ] "cargo fmt --check";
          clippy = cargoCheck "clippy" [
            pkgs.clippy
          ] "cargo clippy --all-targets --offline -- -D warnings";
          test = cargoCheck "test" [ pkgs.util-linux ] ''
            cargo test --offline -- --skip an_edit_of_the_address_and_the_token
            ${inRuntime} cargo test --offline -p sauce-cli --test mattermost an_edit_of_the_address_and_the_token
          '';
          decrypt = cargoCheck "decrypt" [ (python pkgs) ] ''
            cargo run --offline --quiet --example decrypt_fixture -- example/snakeoil/admin.key > secret.sauce.yaml
            python tools/sauce-decrypt.py secret.sauce.yaml example/snakeoil/admin.key --name test/secret > actual
            printf 'name: test/secret\nversion: 4\nset: 2026-11-10\nissued: 2026-11-01\nexpires: 2027-02-10\ngenerator: %s\nformerly: old/name\nrevoke: true\nlength: 13\n' \
              0707070707070707070707070707070707070707070707070707070707070707 > expected
            cmp expected actual
            python tools/sauce-decrypt.py secret.sauce.yaml example/snakeoil/admin.key --print > actual
            printf 'name: test/secret\nversion: 4\nset: 2026-11-10\nissued: 2026-11-01\nexpires: 2027-02-10\ngenerator: %s\nformerly: old/name\nrevoke: true\nvalue: correct horse\n' \
              0707070707070707070707070707070707070707070707070707070707070707 > expected
            cmp expected actual
            python -c 'from pathlib import Path; s = Path("secret.sauce.yaml").read_text(); i = s.index("      - X25519 ") + len("      - X25519 "); j = s.index(" ", i); Path("damaged.sauce.yaml").write_text(s[:i] + "AA" + s[j:])'
            python tools/sauce-decrypt.py damaged.sauce.yaml example/snakeoil/admin.key --print > actual
            cmp expected actual
            cargo run --offline --quiet --example decrypt_fixture -- example/snakeoil/admin.key issuer > issued.sauce.yaml
            head -n 1 issued.sauce.yaml | grep -x 'sauce: 2'
            python tools/sauce-decrypt.py issued.sauce.yaml example/snakeoil/admin.key > actual
            printf 'name: test/secret\nversion: 4\nset: 2026-11-10\nissued: 2026-11-01\nexpires: 2027-02-10\nissuer: home-assistant-token %s 0123456789abcdef0123456789abcdef\ninput: url home/url 3\nformerly: old/name\nrevoke: true\nlength: 13\n' \
              0909090909090909090909090909090909090909090909090909090909090909 > expected
            cmp expected actual
            sed -i '1s/^sauce: 2$/sauce: 1/' issued.sauce.yaml
            if python tools/sauce-decrypt.py issued.sauce.yaml example/snakeoil/admin.key > actual; then exit 1; fi
            test ! -s actual
            python -c 'from pathlib import Path; s = Path("secret.sauce.yaml").read_bytes(); Path("crlf.sauce.yaml").write_bytes(s.replace(b"\n", b"\r\n"))'
            if python tools/sauce-decrypt.py crlf.sauce.yaml example/snakeoil/admin.key > actual; then exit 1; fi
            test ! -s actual
            if python tools/sauce-decrypt.py secret.sauce.yaml example/snakeoil/admin.key --name wrong > actual; then exit 1; fi
            test ! -s actual
            python -c 'from pathlib import Path; p = Path("secret.sauce.yaml"); p.write_text(p.read_text().replace("name: test/secret", "name: test/other"))'
            if python tools/sauce-decrypt.py secret.sauce.yaml example/snakeoil/admin.key > actual; then exit 1; fi
            test ! -s actual
            cargo run --offline --quiet --example decrypt_fixture -- example/snakeoil/admin.key > secret.sauce.yaml
            python -c 'from pathlib import Path; p = Path("secret.sauce.yaml"); s = p.read_text(); i = s.index("commitment: ") + len("commitment: "); p.write_text(s[:i] + ("A" if s[i] != "A" else "B") + s[i+1:])'
            if python tools/sauce-decrypt.py secret.sauce.yaml example/snakeoil/admin.key > actual; then exit 1; fi
            test ! -s actual
          '';
          example = pkgs.runCommand "sauce-example" { } (
            if failed == [ ] then
              "touch $out"
            else
              "echo ${lib.escapeShellArg (lib.concatMapStringsSep "\n" (fact: fact.message) failed)} >&2; exit 1"
          );
          host-keys = pkgs.runCommand "sauce-host-keys" { nativeBuildInputs = [ pkgs.jq pkgs.nix ]; } ''
            export HOME="$TMPDIR" NIX_REMOTE="local?root=$TMPDIR/store"
            mkdir keys
            echo throwaway > keys/ssh_host_ed25519_key
            key="$PWD/keys/ssh_host_ed25519_key"
            copies() { find "$TMPDIR/store/nix/store" -maxdepth 1 -name '*-ssh_host_ed25519_key' | wc -l; }
            nix-instantiate --read-write-mode --eval --strict --json -E "
              import ${./nix/host-keys.nix} {
                enable = true;
                generateHostKeys = false;
                hostKeys = [
                  { type = \"ed25519\"; path = $key; }
                  { type = \"ed25519\"; path = \"/etc/ssh/ssh_host_ed25519_key\"; }
                  { type = \"rsa\"; path = \"/etc/ssh/ssh_host_rsa_key\"; }
                  { type = \"ed25519\"; path = \"${builtins.storeDir}/x-ssh_host_ed25519_key\"; }
                  { type = \"ed25519\"; path = \"etc/ssh/ssh_host_ed25519_key\"; }
                  { type = \"ed25519\"; path = \"PUBLIC-MARKER-ONE\\nPUBLIC-MARKER-TWO\"; }
                ];
              }" > result
            cat result
            jq -e '.paths == ["/etc/ssh/ssh_host_ed25519_key"]' result
            jq -e '[.warnings[] | capture("^services.openssh.hostKeys entry (?<n>[0-9]+) ").n] == ["1", "4", "5", "6"]' result
            if jq -r '.warnings[]' result | grep -q -e PUBLIC-MARKER -e "$key" -e x-ssh_host_ed25519_key; then
              echo "a warning prints a refused path" >&2
              exit 1
            fi
            test "$(copies)" -eq 0
            nix-instantiate --read-write-mode --eval -E "\"\''${$key}\"" > /dev/null
            test "$(copies)" -eq 1
            touch $out
          '';
          derive =
            pkgs.runCommand "sauce-derive"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  (pkgs.python3.withPackages (ps: [ ps.bcrypt ]))
                ];
              }
              ''
                cd "$TMPDIR"
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                flags="--manifest ${deriveManifests}"
                sauce generate $flags
                printf 'correct horse' | sauce set radicale/luc $flags | tee set
                grep -x '✓ Derived radicale/htpasswd (v2)' set
                sauce get radicale/htpasswd --print $flags > htpasswd
                sauce get radicale/gen --print $flags > gen
                # pyca/bcrypt, which Radicale calls, wraps the bcrypt crate that sauce hashes with.
                python - <<'EOF'
                import bcrypt
                lines = dict(line.split(":", 1) for line in open("htpasswd").read().splitlines())
                assert sorted(lines) == ["gen", "luc"], sorted(lines)
                assert lines["luc"].startswith("$2b$10$")
                assert bcrypt.checkpw(b"correct horse", lines["luc"].encode())
                assert not bcrypt.checkpw(b"correct horsf", lines["luc"].encode())
                assert bcrypt.checkpw(open("gen", "rb").read(), lines["gen"].encode())
                EOF
                files() { find . -name '*.sauce.yaml' -print0 | sort -z | xargs -0 sha256sum; }
                files > before
                sauce generate $flags
                files | cmp before -

                sed 's|^luc:\$2b\$10\$|luc:$2b$31$|' htpasswd > raw
                sauce set radicale/htpasswd $flags < raw 2> out
                grep -x '! radicale/htpasswd is derived, and sauce generate or the next change of a password that it reads writes it again' out
                timeout 60 sauce generate $flags
                sauce get radicale/htpasswd --print $flags > htpasswd
                python - <<'EOF'
                import bcrypt
                lines = dict(line.split(":", 1) for line in open("htpasswd").read().splitlines())
                assert lines["luc"].startswith("$2b$10$"), lines["luc"][:7]
                assert bcrypt.checkpw(b"correct horse", lines["luc"].encode())
                EOF
                touch $out
              '';
          list =
            pkgs.runCommand "sauce-list"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.gitMinimal
                  pkgs.nix
                ];
              }
              ''
                cd ${self}
                sauce list --manifest ${manifests} 2> "$TMPDIR/stderr" | tee $out
                grep -F 'are not checked, because no private key of an admin is set' "$TMPDIR/stderr"
                test "$(tail -n +2 $out | wc -l)" -eq 14
                grep -E '^NAME +MACHINES +MADE BY +SET +EXPIRES +STATE$' $out
                grep -E '^backup/ssh-key +backup,offsite +ssh-ed25519 +✗$' $out
                grep -E '^ddclient/api-token +notes +set +✗$' $out
                grep -E '^hedgedoc/db-password +notes +alphanum, 40<48 +✗$' $out
                grep -E '^hedgedoc/session-secret +notes +base64url, 32 B +✗$' $out
                grep -E '^restic/password +notes,offsite +once alphanum, 40<48 +✗$' $out

                cd "$TMPDIR"
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                sauce generate $flags
                printf token | sauce set ddclient/api-token --expires "$(date -u -d '+10 days' +%F)" $flags

                sauce list $flags 2> /dev/null | tee without
                [[ $(grep -c '✓$' without) -eq 8 ]]
                printf '%s\n' \
                  'NAME                       MACHINES        MADE BY               SET  EXPIRES  STATE' \
                  'acme/cloudflare-token      notes           cloudflare-token                    ✗' \
                  | cmp - <(head -n 2 without)
                grep -E '^ddclient/api-token +notes +set +✓$' without

                SAUCE_IDENTITY=example/snakeoil/admin.key sauce list $flags 2> stderr | tee with
                test ! -s stderr
                [[ $(grep -c '✓$' with) -eq 7 ]]
                grep -E '^ddclient/api-token +notes +set +(today|1d ago) +in (9|10)d +!$' with
                grep -E '^restic/password +notes,offsite +once alphanum, 40<48 +(today|1d ago) +✓$' with
                if sauce list $flags --identity example/snakeoil/missing.key; then
                  exit 1
                fi

                export HOME="$TMPDIR/home"
                export XDG_CACHE_HOME="$HOME/.cache"
                export NIX_REMOTE="local?root=$TMPDIR/manifest-store"
                export NIX_CONFIG="experimental-features = nix-command flakes"
                mkdir -p "$HOME" "$TMPDIR/tracked-flake"
                cd "$TMPDIR/tracked-flake"
                git init -q
                cat > flake.nix <<'EOF'
                {
                  outputs = { self }: {
                    nixosConfigurations.fixture = {
                      options.sauce = {};
                      config.sauce.manifest = {
                        recipient = "${(manifest "backup").recipient}";
                        adminRecipients = { age = [ "${lib.head (manifest "backup").adminRecipients.age}" ]; pgp = []; };
                        secrets.''${import ./declaration.nix} = {
                          file = "fixture.sauce.yaml";
                          once = { encoding = "hex"; bytes = 16; };
                        };
                        read = [];
                      };
                    };
                    nixosConfigurations.broken =
                      if import ./broken.nix then throw "fixture eval failure" else { options = {}; };
                  };
                }
                EOF
                printf '"test/before"\n' > declaration.nix
                printf 'false\n' > broken.nix
                git add flake.nix declaration.nix broken.nix
                sauce list | grep '^test/before '
                cache=("$XDG_CACHE_HOME"/sauce/*.json)
                before=$(stat -c %i "$cache")
                sauce list > /dev/null
                test "$(stat -c %i "$cache")" = "$before"
                printf '"test/after"\n' > declaration.nix
                sauce list > current
                grep '^test/after ' current
                ! grep '^test/before ' current

                cp "$cache" complete-cache
                printf 'true\n' > broken.nix
                if sauce list > partial 2> failed; then exit 1; fi
                grep '^test/after ' partial
                cmp complete-cache "$cache"
                if sauce generate > /dev/null 2> failed; then exit 1; fi
                grep -F '"broken"' failed
                test ! -e fixture.sauce.yaml
                printf 'false\n' > broken.nix
                printf '"db"\n' > declaration.nix
                sauce list > short 2> /dev/null
                printf '%s\n' \
                  'NAME  MACHINES  MADE BY         SET  EXPIRES  STATE' \
                  'db    fixture   once hex, 16 B                ✗' \
                  | cmp - short

                mkdir "$TMPDIR/dep"
                printf '{ outputs = _: { }; }\n' > "$TMPDIR/dep/flake.nix"
                sed -i "s|outputs = { self }:|inputs.dep.url = \"path:$TMPDIR/dep\"; outputs = { self, ... }:|" flake.nix
                git add flake.nix
                cp "$TMPDIR/checkout/example/secrets/sso/miniflux.sauce.yaml" leftover.sauce.yaml
                sauce remove sso/miniflux --dry-run | grep -F leftover.sauce.yaml
                sauce list > /dev/null 2>&1
                test ! -e flake.lock
                test -e leftover.sauce.yaml
                sauce remove sso/miniflux --yes
                test -e flake.lock
                test ! -e leftover.sauce.yaml
              '';
          generate =
            pkgs.runCommand "sauce-generate"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.util-linux
                  pkgs.wireguard-tools
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                keys=example/snakeoil

                mkdir -p example/secrets
                sauce generate --dry-run $flags --identity "$keys/missing.key" </dev/null > preview
                test -z "$(find example/secrets -mindepth 1 -print -quit)"
                sauce generate $flags > generated
                diff generated <(tail -n +2 preview)
                test -f example/secrets/backup/ssh-key.sauce.yaml
                test -f example/secrets/backup/ssh-key.pub
                test ! -e example/secrets/backup/ssh-key.sauce.pub
                find example/secrets -type f | sort | xargs sha256sum > first
                sauce generate $flags
                find example/secrets -type f | sort | xargs sha256sum | diff first -

                rawFlags="--manifest ${rawManifests}"
                sauce generate $rawFlags
                test -f example/secrets/duplex/server-key.sauce.yaml
                [[ $(sauce get duplex/server-key --print $rawFlags --identity $keys/admin.key | wc -c) -eq 32 ]]
                find example/secrets -type f | sort | xargs sha256sum > raw-first
                sauce generate $rawFlags
                find example/secrets -type f | sort | xargs sha256sum | diff raw-first -
                rm -r example/secrets/duplex

                wgFlags="--manifest ${wireguardManifests}"
                sauce generate $wgFlags
                test -f example/secrets/wg/home.sauce.yaml
                test -f example/secrets/wg/home.pub
                test ! -e example/secrets/wg/home.sauce.pub
                sauce get wg/home --print $wgFlags --identity $keys/admin.key > wg-private
                [[ $(wc -c < wg-private) -eq 44 ]]
                wg pubkey < wg-private | diff - example/secrets/wg/home.pub
                find example/secrets -type f | sort | xargs sha256sum > wg-first
                sauce generate $wgFlags
                find example/secrets -type f | sort | xargs sha256sum | diff wg-first -
                rm -r example/secrets/wg

                value=$(sauce get hedgedoc/db-password --print $flags --identity $keys/admin.key)
                [[ $value =~ ^[A-Za-z0-9]{40,48}$ ]]
                sauce get restic/password --print $flags --identity $keys/admin.key | grep -Eqx '[A-Za-z0-9]{40,48}'
                [[ $(sauce get hedgedoc/session-secret --print $flags --identity $keys/admin.key) =~ ^[A-Za-z0-9_-]{43}$ ]]
                if sauce get hedgedoc/db-password --print $flags --identity $keys/backup.key; then
                  exit 1
                fi

                good=$PWD/$keys/admin.key
                wrong=$PWD/$keys/backup.key
                export HOME="$TMPDIR/home" XDG_CONFIG_HOME="$TMPDIR/config"
                mkdir -p "$HOME/.config/sops/age" "$XDG_CONFIG_HOME/sops/age"
                clear() { rm -f "$HOME/.config/sops/age/keys.txt" "$XDG_CONFIG_HOME/sops/age/keys.txt"; assign=(); }
                add() {
                  case $1 in
                    0) assign+=("SAUCE_IDENTITY=$2") ;;
                    1) assign+=("SOPS_AGE_KEY=$(cat "$2")") ;;
                    2) assign+=("SOPS_AGE_KEY_FILE=$2") ;;
                    3) assign+=("SOPS_AGE_KEY_CMD=cat $2") ;;
                    4) cp "$2" "$XDG_CONFIG_HOME/sops/age/keys.txt" ;;
                    5) cp "$2" "$HOME/.config/sops/age/keys.txt" ;;
                  esac
                }
                opens() { env "''${assign[@]}" sauce get hedgedoc/db-password --print $flags; }
                for i in 0 1 2 3 4 5; do
                  clear; add $i $good
                  [[ $(opens) == "$value" ]]
                  for j in 0 1 2 3 4 5; do
                    (( j > i )) || continue
                    clear; add $i $good; add $j $wrong
                    [[ $(opens) == "$value" ]]
                    clear; add $i $wrong; add $j $good
                    if opens; then
                      exit 1
                    fi
                  done
                done
                clear

                goodkey=$(grep AGE-SECRET-KEY $good)
                wrongkey=$(grep AGE-SECRET-KEY $wrong)
                [[ $(SOPS_AGE_KEY="$wrongkey $goodkey" sauce get hedgedoc/db-password --print $flags) == "$value" ]]
                [[ $(SOPS_AGE_KEY= SOPS_AGE_KEY_FILE=$good sauce get hedgedoc/db-password --print $flags) == "$value" ]]

                bogus=AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ
                for key in "$bogus" "$wrongkey"; do
                  if SOPS_AGE_KEY=$key sauce get hedgedoc/db-password --print $flags > out 2> error; then
                    exit 1
                  fi
                  grep -F SOPS_AGE_KEY error
                  if grep -F "$key" out error; then
                    exit 1
                  fi
                done

                printf '#!/bin/sh\necho from-command >&2\ncat %s\nexit 3\n' "$good" > key-command
                chmod +x key-command
                if SOPS_AGE_KEY_CMD=$PWD/key-command sauce get hedgedoc/db-password --print $flags > out 2> error; then
                  exit 1
                fi
                grep -F from-command error
                grep -F SOPS_AGE_KEY_CMD error
                if grep -F "$goodkey" out error; then
                  exit 1
                fi
                if SOPS_AGE_KEY_CMD="cat $good; touch $PWD/shell-ran" sauce get hedgedoc/db-password --print $flags 2> error; then
                  exit 1
                fi
                grep -F SOPS_AGE_KEY_CMD error
                test ! -e shell-ran
                cat > key-long <<EOF
                #!/bin/sh
                cat $good
                head -c 131072 /dev/zero | tr '\0' '\n'
                EOF
                chmod +x key-long
                if SOPS_AGE_KEY_CMD=$PWD/key-long sauce get hedgedoc/db-password --print $flags 2> error; then
                  exit 1
                fi
                grep -F SOPS_AGE_KEY_CMD error

                export SAUCE_IDENTITY=$keys/admin.key
                stored() { grep '^value: ' example/secrets/ddclient/api-token.sauce.yaml | cut -d' ' -f2 | base64 -d | wc -c; }
                head -c 253 /dev/zero | tr '\0' a | sauce set ddclient/api-token $flags 2> error
                test ! -s error
                [[ $(stored) -eq 1040 ]]
                longFlags="--manifest ${longManifests}"
                head -c 4097 /dev/zero | tr '\0' a | sauce set ddclient/api-token $longFlags 2> error
                grep -x '! the value of ddclient/api-token is longer than its bound of 4096 bytes; raise maxLength in its declaration to declare it' error
                [[ $(stored) -eq 8208 ]]
                head -c 4096 /dev/zero | tr '\0' a | sauce set ddclient/api-token $longFlags 2> error
                test ! -s error
                [[ $(stored) -eq 8208 ]]

                certs=${certificates}
                show() { facts=$(sauce get ddclient/api-token $longFlags); grep -q '^version: ' <<< "$facts"; }
                fact() { grep '^expires:' <<< "$facts" || true; }
                expect() { show; [[ $(fact) == "$1" ]]; }
                sauce set ddclient/api-token $longFlags < $certs/first.pem
                expect 'expires: 2031-03-04'
                sauce set ddclient/api-token $longFlags < $certs/late.pem
                expect 'expires: 2099-06-07'
                first=$(( ( $(date -u -d 2099-06-07 +%s) - $(date -u -d "$(date -u +%F)" +%s) ) / 86400 ))
                listed=$(sauce list $longFlags | grep '^ddclient/api-token ')
                second=$(( ( $(date -u -d 2099-06-07 +%s) - $(date -u -d "$(date -u +%F)" +%s) ) / 86400 ))
                grep -E " in ($first|$second)d " <<< "$listed"
                cat $certs/first.pem $certs/second.pem | sauce set ddclient/api-token $longFlags
                expect 'expires: 2031-03-04'
                { printf -- '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n'; cat $certs/second.pem; } | sauce set ddclient/api-token $longFlags
                expect 'expires: 2033-05-06'
                sauce set ddclient/api-token $longFlags --expires 2040-01-02 < $certs/first.pem
                expect 'expires: 2040-01-02'
                printf 'plain text' | sauce set ddclient/api-token $longFlags
                expect ""
                printf -- '-----BEGIN CERTIFICATE-----\n!!\n-----END CERTIFICATE-----\n' | sauce set ddclient/api-token $longFlags
                expect ""
                [[ $(sauce get ddclient/api-token --print $longFlags | head -n 1) == '-----BEGIN CERTIFICATE-----' ]]
                sauce set ddclient/api-token $longFlags < $certs/never.pem
                expect ""

                on_ramfs() { ${inRuntime} "$@"; }
                printf '{ echo "ddclient/api-token: |"; sed "s/^/  /" %s; } > "$1"\n' $certs/second.pem > certificate-editor
                on_ramfs env EDITOR="sh $PWD/certificate-editor" sauce edit ddclient/api-token $longFlags
                expect 'expires: 2033-05-06'
                echo 'echo "ddclient/api-token: changed" > "$1"' > text-editor
                on_ramfs env EDITOR="sh $PWD/text-editor" sauce edit ddclient/api-token $longFlags
                [[ $(sauce get ddclient/api-token --print $longFlags) == changed ]]
                expect 'expires: 2033-05-06'
                printf '{ echo "ddclient/api-token: |"; sed "s/^/  /" %s; } > "$1"\n' $certs/never.pem > never-editor
                on_ramfs env EDITOR="sh $PWD/never-editor" sauce edit ddclient/api-token $longFlags
                expect ""
                touch $out
              '';
          prefix =
            pkgs.runCommand "sauce-prefix"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.age
                  pkgs.jq
                  pkgs.sops
                  pkgs.util-linux
                ];
              }
              ''
                export HOME="$TMPDIR/home"
                mkdir -p "$HOME"
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${prefixManifests}"
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                value() { sauce get "$1" --print $flags; }
                stored() { grep '^value: ' example/secrets/ntfy/$1.sauce.yaml | cut -d' ' -f2 | base64 -d | wc -c; }

                sauce generate $flags
                [[ $(value ntfy/token) =~ ^tk_[A-Za-z0-9]{29,31}$ ]]
                [[ $(value ntfy/salt) =~ ^salt_[0-9a-f]{16}$ ]]
                [[ $(value ntfy/wide) =~ ^tk_[A-Za-z0-9]{250}$ ]]
                [[ $(stored token) -eq 272 ]]
                [[ $(stored wide) -eq 1040 ]]
                lengths=
                for _ in $(seq 60); do
                  sauce rotate ntfy/token $flags
                  token=$(value ntfy/token)
                  [[ $token =~ ^tk_[A-Za-z0-9]{29,31}$ ]]
                  lengths+=" $(( ''${#token} - 3 ))"
                done
                [[ $(printf '%s\n' $lengths | sort -un | tr '\n' ' ') == '29 30 31 ' ]]

                jq '.notes.secrets."ntfy/token".maxLength = 33' ${prefixManifests} > short.json
                if sauce generate --dry-run --manifest short.json < /dev/null > out 2>&1; then
                  exit 1
                fi
                cat out
                grep -F 'makes values of up to 34 bytes, more than its maxLength of 33' out

                jq '.notes.secrets."ntfy/token".generator.min = 3 | .notes.secrets."ntfy/token".generator.max = 3' ${prefixManifests} > crowded.json
                if sauce generate --dry-run --manifest crowded.json < /dev/null > out 2>&1; then
                  exit 1
                fi
                cat out
                grep -F 'has no random characters or bytes' out

                printf tk_manualmanualmanualmanualmanual1 | sauce set ntfy/token $flags 2> out
                cat out
                test ! -s out
                [[ $(value ntfy/token) == tk_manualmanualmanualmanualmanual1 ]]
                printf manual | sauce set ntfy/token $flags 2> out
                cat out
                grep -x '! the value of ntfy/token does not start with "tk_", the prefix of its declaration' out
                [[ $(value ntfy/token) == manual ]]
                printf tk_short | sauce set ntfy/token $flags 2> out
                grep -x '! the value of ntfy/token is shorter than the 32 bytes that its declaration makes' out
                printf 'tk_%s' "$(head -c 300 /dev/zero | tr '\0' a)" > long
                sauce set ntfy/token $flags < long 2> out
                cat out
                grep -x '! the value of ntfy/token is longer than its bound of 34 bytes, so its file shows a larger size than declared; raise maxLength in its declaration to declare it' out
                [[ $(value ntfy/token) == "$(cat long)" ]]
                [[ $(stored token) -eq 1040 ]]
                head -c 65533 /dev/zero | tr '\0' a > huge
                if sauce set ntfy/token $flags < huge > out 2>&1; then
                  exit 1
                fi
                cat out
                grep -x 'error: the value of ntfy/token is longer than the 65532 bytes that a file holds' out
                [[ $(value ntfy/token) == "$(cat long)" ]]

                on_ramfs() { ${inRuntime} "$@"; }
                echo 'sed -i "s|^ntfy/token: .*|ntfy/token: tk_editededitededitededitededited|" "$1"' > good-editor
                on_ramfs env EDITOR="sh $PWD/good-editor" sauce edit ntfy/token $flags
                [[ $(value ntfy/token) == tk_editededitededitededitededited ]]
                cat > bad-editor <<EOF
                if grep -qF '# sauce: fix the errors above' "\$1"; then
                  cp "\$1" $PWD/seen
                else
                  sed -i 's|^ntfy/token: .*|ntfy/token: edited|' "\$1"
                fi
                EOF
                if on_ramfs script -qec "env NO_COLOR=1 EDITOR='sh $PWD/bad-editor' sauce edit ntfy/token $flags" /dev/null <<< n > out; then
                  exit 1
                fi
                tr -d '\r' < out
                grep -F 'Save it anyway? [y/N]' out
                head -n 2 seen | grep -Ex '# error: line [0-9]+: ntfy/token does not start with "tk_", the prefix of its declaration|# sauce: fix the errors above, or quit to cancel' | wc -l | grep -x 2
                grep -F 'the buffer still has errors, and nothing was written' out
                [[ $(value ntfy/token) == tk_editededitededitededitededited ]]
                on_ramfs script -qec "env EDITOR='sh $PWD/bad-editor' sauce edit ntfy/token $flags" /dev/null <<< y > out
                [[ $(value ntfy/token) == edited ]]
                on_ramfs env EDITOR="sh $PWD/good-editor" sauce edit ntfy/token $flags
                on_ramfs env EDITOR="sh $PWD/bad-editor" sauce edit ntfy/token $flags 2> out
                grep -Ex '! line [0-9]+: ntfy/token does not start with "tk_", the prefix of its declaration' out
                [[ $(value ntfy/token) == edited ]]

                age-keygen -o "$TMPDIR/sops.key" 2> /dev/null
                export SOPS_AGE_KEY_FILE="$TMPDIR/sops.key"
                printf 'good: tk_imported\nbad: imported\n' > plain.yaml
                sops encrypt --age "$(age-keygen -y "$SOPS_AGE_KEY_FILE")" --input-type yaml --output-type yaml plain.yaml > plain.sops.yaml
                rm plain.yaml example/secrets/ntfy/token.sauce.yaml
                printf '{ "bad": "ntfy/token" }\n' > bad.json
                sauce import plain.sops.yaml bad.json $flags 2> out
                cat out
                grep -x 'warning: "bad": the value of ntfy/token does not start with "tk_", the prefix of its declaration' out
                [[ $(value ntfy/token) == imported ]]
                rm example/secrets/ntfy/token.sauce.yaml
                printf '{ "good": "ntfy/token" }\n' > good.json
                sauce import plain.sops.yaml good.json $flags
                [[ $(value ntfy/token) == tk_imported ]]

                jq '.notes.secrets."ntfy/wide".generator.prefix = "ak_"' ${prefixManifests} > changed.json
                sauce status --manifest changed.json | grep -E '^! ntfy/wide +generator changed +sauce rotate ntfy/wide$'
                touch $out
              '';
          readers =
            pkgs.runCommand "sauce-readers"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.util-linux
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                wider="--manifest ${widerManifests}"
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                export NO_COLOR=1
                files() { find example/secrets -type f | sort | xargs sha256sum; }
                sauce generate $flags
                printf token | sauce set ddclient/api-token $flags
                files > before

                if printf token | sauce set ddclient/api-token $wider 2> error; then exit 1; fi
                diff - error <<'EOF'
                These readers change. A key that gets access learns a value that exists:
                  offsite (age) age1gxja8jf28w6scdug3ncevhr929uht3qggyhuptedv7sghn52ug4sqzqgt8  gets 1
                    └─ ddclient/api-token
                error: reader changes not approved
                hint: add --yes to approve them with no terminal
                Nothing changed.
                EOF
                diff before <(files)
                if script -qec "sauce set ddclient/api-token $wider" /dev/null <<< n > refused; then exit 1; fi
                grep -F 'Encrypt the value for these readers? [y/N]' refused
                diff before <(files)

                script -qec "sauce set ddclient/api-token $wider" /dev/null <<< $'y\ntoken' > approved
                grep -F '✓ Saved ddclient/api-token (v2)' approved
                [[ $(sauce get ddclient/api-token --print $wider --identity example/snakeoil/offsite.key) == token ]]

                printf token | sauce set ddclient/api-token --yes $flags 2> error > out
                diff - error <<'EOF'
                These readers change. A key that gets access learns a value that exists:
                  offsite (age) age1gxja8jf28w6scdug3ncevhr929uht3qggyhuptedv7sghn52ug4sqzqgt8  loses 1
                    └─ ddclient/api-token
                EOF
                grep -x '! ddclient/api-token is marked revoke: the value is the same, and a former reader knows it' out
                sauce get ddclient/api-token $flags | grep -x 'revoke: a former reader knows this value'

                script -qec "sauce set ddclient/api-token $wider" /dev/null <<< $'y\ntoken' > approved
                script -qec "sauce set ddclient/api-token $flags" /dev/null <<< $'y\nfresh' > approved
                if grep -F 'is marked revoke' approved; then exit 1; fi
                sauce get ddclient/api-token $flags > facts
                grep -x 'version: 5' facts
                if grep '^revoke:' facts; then exit 1; fi
                [[ $(sauce get ddclient/api-token --print $flags) == fresh ]]
                touch $out
              '';
          daily =
            pkgs.runCommand "sauce-daily"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.util-linux
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                export NO_COLOR=1
                sauce generate $flags
                files() { find example/secrets -type f | sort | xargs sha256sum; }

                files > before
                hedgedoc=$(sauce get sso/hedgedoc --print $flags)
                miniflux=$(sauce get sso/miniflux --print $flags)
                if sauce rotate 'sso/*' $flags < /dev/null 2> error; then exit 1; fi
                grep -F -- '--yes' error
                diff before <(files)
                sauce rotate 'sso/*' --yes $flags
                files > after
                diff <(sed 's/^[0-9a-f]* *//' before) <(sed 's/^[0-9a-f]* *//' after)
                grep -vxFf before after | sed 's/^[0-9a-f]* *//' > changed
                printf '%s\n' example/secrets/sso/hedgedoc.sauce.yaml example/secrets/sso/miniflux.sauce.yaml | diff - changed
                sauce get sso/hedgedoc $flags | grep -x 'version: 2'
                sauce get sso/miniflux $flags | grep -x 'version: 2'
                [[ $(sauce get sso/hedgedoc --print $flags) != "$hedgedoc" ]]
                [[ $(sauce get sso/miniflux --print $flags) != "$miniflux" ]]
                if sauce rotate restic/password $flags; then
                  exit 1
                fi

                lastyear=$(( $(date +%Y) - 1 ))-06-01
                printf token | sauce set ddclient/api-token --expires $lastyear $flags
                sauce status $flags | grep -E "^✗ ddclient/api-token +expired [0-9]+ days ago +sauce set ddclient/api-token$"

                soon=$(date -u -d '+90 days' +%F)
                sauce get ddclient/api-token $flags | grep -v '^expires:' > facts
                files > before
                if sauce expire ddclient/api-token $soon $flags --identity example/snakeoil/missing.key; then
                  exit 1
                fi
                diff before <(files)
                sauce get ddclient/api-token $flags | grep -x "expires: $lastyear"
                sauce expire ddclient/api-token $soon $flags
                sauce list $flags | grep -E '^ddclient/api-token .* in (89|90)d '
                sauce get ddclient/api-token $flags | grep -x "expires: $soon"
                sauce get ddclient/api-token $flags | grep -v '^expires:' | diff facts -
                [[ $(sauce get ddclient/api-token --print $flags) == token ]]
                sauce expire ddclient/api-token --clear $flags
                if sauce get ddclient/api-token $flags | grep '^expires:'; then
                  exit 1
                fi
                sauce get ddclient/api-token $flags | grep -v '^expires:' | diff facts -
                [[ $(sauce get ddclient/api-token --print $flags) == token ]]

                files > before
                if sauce expire hedgedoc/db-password 2030-01-01 --manifest ${boundManifests 253} 2> error; then
                  exit 1
                fi
                grep -F hedgedoc/db-password error
                diff before <(files)

                echo 'echo "ddclient/api-token: edited-token" > "$1"' > editor
                ${inRuntime} bash -c 'EDITOR="sh $PWD/editor" sauce edit ddclient/api-token '"$flags"' && test -z "$(find /run -maxdepth 1 -name "sauce-edit-*")"'
                [[ $(sauce get ddclient/api-token --print $flags) == edited-token ]]
                sauce get ddclient/api-token $flags | grep -x 'note: API token for the DNS zone example.com, made in the dashboard of the DNS provider.'

                cat > editor-env <<'EOF'
                printf %s "''${SOPS_AGE_KEY-unset}" > seen
                echo "ddclient/api-token: edited-token" > "$1"
                EOF
                SOPS_AGE_KEY=not-a-key ${inRuntime} env EDITOR="sh $PWD/editor-env" sauce edit ddclient/api-token $flags
                [[ $(cat seen) == unset ]]

                files > before
                sauce generate --dry-run --manifest ${widerManifests} --identity example/snakeoil/missing.key </dev/null > preview
                grep -Fx '✓ Re-encrypted ddclient/api-token' preview
                diff before <(files)

                script -qec "sauce generate --manifest ${widerManifests}" /dev/null <<< $'y\nn\nn\nn\nn'
                script -qec "sauce generate $flags" /dev/null <<< $'y\nn\nn\nn\nn'
                printf edited-token | sauce set ddclient/api-token $flags | grep -x '! ddclient/api-token is marked revoke: the value is the same, and a former reader knows it'

                printf '%s\n' sso/hedgedoc sso/miniflux | diff - <(sauce search sso $flags)
                if copied=$(sauce get sso/hedgedoc --copy $flags); then
                  exit 1
                fi
                [[ -z $copied ]]

                leftover="--manifest ${leftoverManifests}"
                files > before
                if sauce remove restic/password --yes $flags 2> error; then
                  exit 1
                fi
                grep -F restic/password error
                grep -F notes error
                grep -F offsite error
                diff before <(files)
                sauce remove 'sso/*' --dry-run $leftover | tee preview
                grep -F example/secrets/sso/miniflux.sauce.yaml preview
                if grep -F hedgedoc.sauce.yaml preview; then
                  exit 1
                fi
                diff before <(files)

                if sauce remove ddclient/api-token $leftover < /dev/null 2> error; then
                  exit 1
                fi
                grep -F -- '--yes' error
                diff before <(files)
                if script -qec "sauce remove ddclient/api-token $leftover" /dev/null <<< n; then
                  exit 1
                fi
                diff before <(files)
                script -qec "sauce remove ddclient/api-token $leftover" /dev/null <<< y
                test ! -e example/secrets/ddclient/api-token.sauce.yaml
                sauce remove 'sso/*' --yes $leftover
                test ! -e example/secrets/sso/miniflux.sauce.yaml
                test -e example/secrets/sso/hedgedoc.sauce.yaml

                mkdir "$TMPDIR/outside"
                mv example/secrets/hedgedoc/session-secret.sauce.yaml "$TMPDIR/outside"
                ln -s "$TMPDIR/outside" example/secrets/hedgedoc/linked
                sum=$(sha256sum < "$TMPDIR/outside/session-secret.sauce.yaml")
                if sauce remove hedgedoc/session-secret --yes $leftover; then
                  exit 1
                fi
                [[ $(sha256sum < "$TMPDIR/outside/session-secret.sauce.yaml") == "$sum" ]]
                touch $out
              '';
          damaged =
            pkgs.runCommand "sauce-damaged"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.python3
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                sauce generate $flags
                printf token | sauce set ddclient/api-token $flags
                sauce status $flags > status
                printf '%s\n' \
                  '○ acme/cloudflare-token   unset  sauce set acme/cloudflare-token' \
                  '○ cloudflare/admin-token  unset  sauce set cloudflare/admin-token' \
                  '○ home-assistant/token    unset  sauce set home-assistant/token' \
                  '○ home-assistant/url      unset  sauce set home-assistant/url' \
                  '○ mirror/github-token     unset  sauce set mirror/github-token' \
                  '○ telegram/bot-token      unset  sauce set telegram/bot-token' \
                  | diff - status

                file=example/secrets/hedgedoc/db-password.sauce.yaml
                size=$(stat -c %s $file)
                python -c 'import sys; from pathlib import Path; p = Path(sys.argv[1]); s = p.read_text(); i = s.index("\nvalue: ") + len("\nvalue: "); p.write_text(s[:i] + ("B" if s[i] == "A" else "A") + s[i + 1:])' $file
                test "$(stat -c %s $file)" -eq "$size"

                sauce status $flags > out || true
                cat out
                grep -E '^✗ hedgedoc/db-password +cannot be opened: .*does not decrypt' out
                sauce list $flags > out || true
                cat out
                grep -E '^hedgedoc/db-password .*!$' out
                if sauce get hedgedoc/db-password $flags 2> out; then exit 1; fi
                grep -F 'does not decrypt' out
                touch $out
              '';
          writers =
            pkgs.runCommand "sauce-writers"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                sauce generate $flags
                printf one | sauce set ddclient/api-token $flags

                chmod a-w .
                sauce generate $flags | grep -x '! 6 secrets have no value. Set them with:'
                chmod u+w .

                test -z "$(find example/secrets -name '*.new' -o -name '*.old')"

                generated="backup/ssh-key hedgedoc/db-password hedgedoc/session-secret kanidm/idm-admin-password sso/hedgedoc sso/miniflux"
                values() { for name in $generated; do sauce get $name --print $flags; echo; done; }
                values > before
                rm example/secrets/backup/ssh-key.pub
                mkdir example/secrets/backup/ssh-key.pub
                if sauce rotate '*' --yes $flags > rotated 2>&1; then exit 1; fi
                cat rotated
                grep -F 'example/secrets/backup/ssh-key.pub' rotated
                values | diff before -
                test -z "$(find example/secrets -name '*.new' -o -name '*.old')"
                touch $out
              '';
          buffer =
            pkgs.runCommand "sauce-buffer"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.util-linux
                  pkgs.vim
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                sauce generate $flags
                printf token | sauce set ddclient/api-token $flags

                export HOME="$TMPDIR/home"
                mkdir -p "$HOME/backup" "$HOME/swap" "$HOME/undo"
                printf '%s\n' \
                  'set backup writebackup undofile backupskip= patchmode=.orig' \
                  'set backupdir=~/backup// directory=~/swap// undodir=~/undo//' \
                  "set viminfo='100,<50,n~/viminfo" > "$HOME/.vimrc"

                shared=$(mktemp -d -p /dev/shm)
                trap 'rm -rf "$shared"' EXIT
                sum=$(sha256sum < example/secrets/ddclient/api-token.sauce.yaml)
                if XDG_RUNTIME_DIR=$shared EDITOR="touch $PWD/started" sauce edit ddclient/api-token $flags 2> out; then exit 1; fi
                grep -F 'another user can change /dev/shm' out
                test ! -e started

                RUN_FS=tmpfs ${inRuntime} env EDITOR="touch $PWD/started" sauce edit ddclient/api-token $flags 2> out
                test -e started
                test ! -s out
                [[ $(sha256sum < example/secrets/ddclient/api-token.sauce.yaml) == "$sum" ]]

                printf 'Gccddclient/api-token: vim-token\033:w\r:!find ~/swap ~/backup ~/undo -type f > ~/during\r\r:q\r' \
                  | ${inRuntime} env EDITOR=vim script -qec "sauce edit ddclient/api-token $flags" /dev/null
                [[ $(sauce get ddclient/api-token --print $flags) == vim-token ]]
                test -e "$HOME/during"
                test ! -s "$HOME/during"
                find "$HOME" -type f ! -name .vimrc ! -name during | tee kept
                test ! -s kept
                touch $out
              '';
          edits =
            pkgs.runCommand "sauce-edits"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.jq
                  pkgs.util-linux
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                jq '.notes.secrets["ddclient/other"] = (.notes.secrets["ddclient/api-token"] | .file = "example/secrets/ddclient/other.sauce.yaml")
                  | .notes.secrets["ddclient/keep"] = (.notes.secrets["ddclient/api-token"] | .file = "example/secrets/ddclient/keep.sauce.yaml")' ${manifests} > two.json
                jq '.notes.secrets["ddclient/keep"].maxLength = 5' two.json > low.json
                flags="--manifest $PWD/two.json"
                export SAUCE_IDENTITY=$PWD/example/snakeoil/admin.key
                files() { find example/secrets -type f | sort | xargs sha256sum; }
                value() { sauce get "$1" --print $flags; }
                on_ramfs() { ${inRuntime} "$@"; }

                env -u EDITOR -u XDG_RUNTIME_DIR sauce edit 'sso/*' $flags 2> out
                grep -Fx '  ○ sso/hedgedoc  no file yet  sauce generate' out

                sauce generate $flags
                printf token | sauce set ddclient/api-token $flags
                printf keep-value | sauce set ddclient/keep $flags

                if on_ramfs env EDITOR="touch $PWD/started" sauce edit '*' $flags 2> out; then exit 1; fi
                grep -F "the pattern '*' shows every secret at once" out
                test ! -e started
                echo "cp \"\$1\" $PWD/seen" > look
                files > before
                on_ramfs env EDITOR="sh $PWD/look" sauce edit '*/*' $flags < /dev/null | grep -x 'No value changed.'
                grep -A1 -Ex '# once alphanum, 40<48 +notes,offsite' seen | grep -Ex 'restic/password: [A-Za-z0-9]{40,48}'
                diff before <(files)

                cat > generated <<EOF
                cp "\$1" $PWD/seen
                sed -i 's|^sso/hedgedoc: .*$|sso/hedgedoc: hand-value|' "\$1"
                EOF
                files > before
                on_ramfs env EDITOR="sh $PWD/generated" sauce edit 'sso/*' $flags | grep -x 'edited sso/hedgedoc, version 2'
                grep -A1 -Fx '# generated alphanum, 40<48  notes' seen | grep -Ex 'sso/miniflux: [A-Za-z0-9]{40,48}'
                [[ $(value sso/hedgedoc) == hand-value ]]
                sauce get sso/hedgedoc $flags | grep -x 'made by: sauce set'
                sauce get sso/miniflux $flags | grep -x 'made by: generator encoding=alphanum min=40 max=48'
                diff <(grep -v hedgedoc before) <(files | grep -v hedgedoc)
                on_ramfs env EDITOR="sh $PWD/look" sauce edit sso/hedgedoc $flags
                diff <(printf '%s\n' "# sauce edit 'sso/hedgedoc'" "" '# set  notes' 'sso/hedgedoc: hand-value') seen

                cat > change <<EOF
                cp "\$1" $PWD/seen
                sed -i 's|^ddclient/api-token: token$|ddclient/api-token: new-token|' "\$1"
                EOF
                files > before
                on_ramfs bash -c 'EDITOR="sh $PWD/change" sauce edit "ddclient/*" --manifest $PWD/low.json > out && test -z "$(ls /run)"'
                cat seen
                head -n 1 seen | grep -Fx "# sauce edit 'ddclient/*'"
                grep -Fx '# API token for the DNS zone example.com, made in the dashboard of the DNS provider.' seen
                grep -A1 -Ex '# {10}notes' seen | grep -x 'ddclient/api-token: token'
                grep -A1 -Fx '# max 5 B  notes' seen | grep -x 'ddclient/keep: keep-value'
                grep -x 'ddclient/other:' seen
                grep -x 'edited ddclient/api-token, version 2' out
                [[ $(value ddclient/api-token) == new-token ]]
                diff <(grep -v api-token before) <(files | grep -v api-token)
                test ! -e example/secrets/ddclient/other.sauce.yaml

                cat > retry <<EOF
                if grep -qF '# sauce: fix the errors above' "\$1"; then
                  cp "\$1" $PWD/seen
                  sed -i 's|^ddclient/nope: x$|ddclient/other: first-value|' "\$1"
                else
                  sed -i 's|^ddclient/other:$|ddclient/nope: x|' "\$1"
                fi
                EOF
                on_ramfs env EDITOR="sh $PWD/retry" sauce edit 'ddclient/*' $flags
                head -n 2 seen | diff <(printf '%s\n' '# error: line 15: not a secret in this buffer' '# sauce: fix the errors above, or quit to cancel') -
                sed -n 15p seen | grep -x 'ddclient/nope: x'
                [[ $(value ddclient/other) == first-value ]]
                sauce get ddclient/other $flags | grep -x 'version: 1'

                for edit in '1s|^.*$||' '1s|^.*$|# an edit of an error line|; /^# sauce: fix the errors above/d'; do
                  rm -f rounds
                  cat > stuck <<EOF
                echo round >> $PWD/rounds
                if grep -qF '# sauce: fix the errors above' "\$1"; then
                  sed -i '$edit' "\$1"
                else
                  sed -i 's|^ddclient/other: first-value$|ddclient/other: [x|' "\$1"
                fi
                EOF
                  files > before
                  if on_ramfs env EDITOR="sh $PWD/stuck" sauce edit 'ddclient/*' $flags 2> out; then exit 1; fi
                  grep -F 'the buffer still has errors, and nothing was written' out
                  [[ $(wc -l < rounds) == 2 ]]
                  diff before <(files)
                done

                rm example/secrets/ddclient/api-token.sauce.yaml

                cat > marker <<EOF
                sed -i 's|^ddclient/other: first-value$|ddclient/other: \|\n  # sauce: fix the errors above, or quit to cancel\n  end|' "\$1"
                EOF
                on_ramfs env EDITOR="sh $PWD/marker" sauce edit 'ddclient/*' $flags | grep -x 'edited ddclient/other, version 2'
                [[ $(value ddclient/other) == $'# sauce: fix the errors above, or quit to cancel\nend' ]]

                jq '.notes.secrets["ddclient/api-token"].note = "sauce: fix the errors above, or quit to cancel"' two.json > note.json
                cat > note <<EOF
                echo round >> $PWD/note-rounds
                case \$(wc -l < $PWD/note-rounds) in
                  1) sed -i 's|^ddclient/api-token:$|ddclient/api-token: [x|' "\$1" ;;
                  2) sed -i '0,/^# sauce: fix the errors above/{//d}; s|^ddclient/keep: keep-value$|ddclient/keep: other-value|' "\$1" ;;
                  *) cp "\$1" $PWD/seen; sed -i 's|^ddclient/api-token: \[x$|ddclient/api-token: fixed-token|' "\$1" ;;
                esac
                EOF
                on_ramfs env EDITOR="sh $PWD/note" sauce edit 'ddclient/*' --manifest $PWD/note.json
                grep -Fx "# sauce edit 'ddclient/*'" seen
                [[ $(value ddclient/api-token) == fixed-token ]]
                [[ $(value ddclient/keep) == other-value ]]

                pat="--manifest ${issuerManifests pat}"
                printf github_pat_first | sauce set github/pat --expires 2030-01-02 $pat
                echo 'sed -i "s|^github/pat: github_pat_first$|github/pat: ghp_abcdef|" "$1"' > issued
                on_ramfs env EDITOR="sh $PWD/issued" sauce edit github/pat $pat 2> out | grep -x 'edited github/pat, version 2'
                grep -Ex '! line [0-9]+: github/pat is a classic GitHub token; .*' out
                [[ $(sauce get github/pat --print $pat) == ghp_abcdef ]]
                sauce get github/pat $pat > facts
                grep -x 'made by: sauce set, for the github-pat issuer' facts
                grep -x "expires: $(date -u -d '+90 days' +%F)" facts
                touch $out
              '';
          issuers =
            pkgs.runCommand "sauce-issuers"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.jq
                  pkgs.util-linux
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${issuerManifests pat}"
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                export NO_COLOR=1
                file=example/secrets/github/pat.sauce.yaml
                token=github_pat_example
                files() { find example/secrets -type f | sort | xargs sha256sum; }

                sauce generate $flags | grep -F 'sauce set github/pat'
                sauce list $flags 2> /dev/null | grep -E '^github/pat +notes +github-pat '

                script -qec "sauce set github/pat $flags" /dev/null <<< "$token"$'\n'n > hint
                grep -F 'Check github/pat at api.github.com? It sends 1 request: token check. [Y/n]' hint
                if grep -F '→ Checking' hint; then exit 1; fi
                head -n 1 $file | grep -x 'sauce: 2'
                sauce get github/pat $flags > facts
                grep -x "expires: $(date -u -d '+90 days' +%F)" facts
                grep -x 'made by: sauce set, for the github-pat issuer' facts
                [[ $(sauce get github/pat --print $flags) == "$token" ]]

                files > before
                if script -qec "sauce set github/pat $flags" /dev/null <<< "$token"$'\n' > sent; then exit 1; fi
                grep -F '→ Checking' sent
                diff before <(files)

                if sauce check $flags; then exit 1; fi
                if sauce check hedgedoc/db-password --yes $flags; then exit 1; fi
                if sauce check 'hedgedoc/*' --yes $flags; then exit 1; fi
                diff before <(files)

                printf ghp_abcdef | sauce set github/pat $flags 2> out
                grep -x '! the value of github/pat is a classic GitHub token; this declaration needs a fine-grained token, which starts with github_pat_' out
                [[ $(sauce get github/pat --print $flags) == ghp_abcdef ]]
                printf %s "$token" | sauce set github/pat --expires 2030-01-02 $flags
                sauce get github/pat $flags | grep -x 'expires: 2030-01-02'

                changed="--manifest ${issuerManifests (pat // { days = 60; })}"
                sauce status $changed | grep -E '^! github/pat .*sauce set github/pat$'
                printf %s "$token" | sauce set github/pat $changed
                sauce get github/pat $changed | grep -x 'expires: 2030-01-02'
                printf %s "''${token}2" | sauce set github/pat $changed
                sauce get github/pat $changed | grep -x "expires: $(date -u -d '+60 days' +%F)"
                if sauce status $changed | grep -F github/pat; then exit 1; fi
                printf %s "$token" | sauce set github/pat --issued 2026-01-01 $changed
                sauce get github/pat $changed | grep -x 'expires: 2026-03-02'

                jq 'del(.notes.secrets."github/pat".issuer)' ${issuerManifests pat} > plain.json
                printf 'plain text' | sauce set github/pat --manifest plain.json
                head -n 1 $file | grep -x 'sauce: 1'
                sauce status $flags | grep -E '^! github/pat '

                refused() {
                  jq "$1" ${issuerManifests pat} > refused.json
                  if sauce list --manifest refused.json > /dev/null; then exit 1; fi
                }
                refused '.notes.secrets."github/pat".issuer.days = 400'
                refused '.notes.secrets."github/pat".issuer.type = "gitlab-pat"'
                refused '.notes.secrets."github/pat".issuer.account = { secret: "hedgedoc/db-password" }'
                refused '.notes.secrets."github/pat".issuer.account = { secret: "github/owner" }'
                refused '.notes.secrets."github/pat".generator = { keypair: "ssh-ed25519" }'

                if sauce rotate github/pat $flags; then exit 1; fi

                ha="--manifest ${homeAssistantManifests}"
                sauce generate $ha | grep -A1 -F 'sauce set homeassistant/url' | grep -F 'sauce set homeassistant/token'
                b64() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
                hass="$(printf '{"alg":"HS256","typ":"JWT"}' | b64).$(printf '{"iss":"5d6f2a","iat":1764000000,"exp":2079360000}' | b64).$(head -c 32 /dev/zero | tr '\0' x | b64)"
                files > before
                if printf %s "$hass" | sauce set homeassistant/token $ha; then exit 1; fi
                diff before <(files)
                printf http://home.example.org | sauce set homeassistant/url $ha 2> out
                grep -F '! the value of homeassistant/url ' out
                if printf %s "$hass" | sauce set homeassistant/token $ha 2> out; then exit 1; fi
                grep -F 'error: homeassistant/token uses homeassistant/url as its ' out
                rm example/secrets/homeassistant/url.sauce.yaml
                diff before <(files)

                jq '{ notes: (.notes | .secrets |= with_entries(select(.key | startswith("home")))) }' ${homeAssistantManifests} > walk.json
                printf http://bad.example.org | sauce set home-assistant/url --manifest $PWD/walk.json 2> /dev/null
                script -qec "sauce generate --manifest $PWD/walk.json" /dev/null <<< $'y\nn' | tr -d '\r' > walked
                cat walked
                grep -F '○ Skipped home-assistant/token' walked
                grep -F 'Set up homeassistant/token? [Y/n]' walked
                rm example/secrets/home-assistant/url.sauce.yaml
                printf https://home.example.org:8123 | sauce set homeassistant/url $ha
                printf %s "$hass" | sauce set homeassistant/token $ha
                sauce get homeassistant/token $ha | grep -x 'expires: 2035-11-22'

                if sauce status $ha | grep -F homeassistant/token; then exit 1; fi
                printf https://ha.example.org | sauce set homeassistant/url $ha
                sauce status $ha | grep -E '^! homeassistant/token '
                printf %s "$hass" | sauce set homeassistant/token $ha
                if sauce status $ha | grep -F homeassistant/token; then exit 1; fi

                jq 'del(.notes.secrets."homeassistant/token".issuer)' ${homeAssistantManifests} > plain.json
                printf 'http://stored.example.org' | sauce set homeassistant/url --manifest plain.json
                if printf %s "$hass" | sauce set homeassistant/token $ha > out 2> error; then exit 1; fi
                if grep -F stored.example.org out error; then exit 1; fi
                mkdir -m 700 /dev/shm/issuers
                echo 'printf http://edited.example.org > "$1"' > editor
                files > before
                if XDG_RUNTIME_DIR=/dev/shm/issuers EDITOR="sh $PWD/editor" sauce edit homeassistant/url $ha; then exit 1; fi
                diff before <(files)

                cf="--manifest ${cloudflareManifests cloudflare}"
                cftoken="cfut_$(printf 'a%.0s' $(seq 48))"
                printf %s "$cftoken" | sauce set cloudflare/acme $cf
                sauce get cloudflare/acme $cf | grep -x "expires: $(date -u -d '+90 days' +%F)"

                files > before
                sauce update cloudflare/acme --dry-run $cf
                changedCf="--manifest ${cloudflareManifests (cloudflare // { permissions = [ "Zone Read" ]; })}"
                sauce update cloudflare/acme --dry-run $changedCf
                if sauce update cloudflare/acme $changedCf; then exit 1; fi
                if sauce revoke cloudflare/acme $cf; then exit 1; fi
                if sauce rotate cloudflare/acme $cf; then exit 1; fi
                diff before <(files)

                jq '.notes.secrets."cloudflare/acme".maxLength = 32' ${cloudflareManifests cloudflare} > short.json
                if sauce list --manifest short.json > /dev/null; then exit 1; fi

                mm="--manifest ${mattermostManifests}"
                sauce generate $mm < /dev/null > listed
                if grep -F 'Set up' listed; then exit 1; fi
                grep -F 'sauce set notes_mattermost_token' listed

                or="--manifest ${openrouterManifests openrouter}"
                orkey="sk-or-v1-$(printf 'a%.0s' $(seq 64))"
                printf %s "$orkey" | sauce set openrouter/acme $or
                sauce get openrouter/acme $or | grep -x "expires: $(date -u -d '+90 days' +%F)"

                files > before
                sauce update openrouter/acme --dry-run $or
                changedOr="--manifest ${openrouterManifests (openrouter // { limit = 50; })}"
                sauce update openrouter/acme --dry-run $changedOr
                if sauce update openrouter/acme $changedOr; then exit 1; fi
                if sauce revoke openrouter/acme $or; then exit 1; fi
                if sauce rotate openrouter/acme $or; then exit 1; fi
                diff before <(files)

                printf %s "$orkey" | sauce set openrouter/acme --issued "$(date -u +%F)" $or
                sauce status $changedOr | grep -E '^! openrouter/acme .*sauce update openrouter/acme$'
                daysOr="--manifest ${openrouterManifests (openrouter // { days = 30; })}"
                sauce status $daysOr | grep -E '^! openrouter/acme .*sauce set openrouter/acme$'

                jq '.notes.secrets."openrouter/acme".issuer.credential = { secret: "ddclient/api-token" }' ${openrouterManifests openrouter} > credential.json
                sauce list --manifest credential.json > /dev/null
                touch $out
              '';
          npm-token =
            pkgs.runCommand "sauce-npm-token"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.jq
                  pkgs.nodejs
                  pkgs.util-linux
                ];
              }
              ''
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                export HOME="$TMPDIR/home" SAUCE_IDENTITY=example/snakeoil/admin.key
                export NO_COLOR=1
                mkdir "$HOME"

                script -qec "sauce set npm/publish --manifest ${
                  issuerManifestsOf "npm/publish" {
                    type = "npm-token";
                    packages = [ "@example/notes" ];
                    permission = "read-write";
                    days = 90;
                  }
                }" /dev/null <<< npm_example0123456789 | tr -d '\r' > hint
                cat hint
                grep -F 'npm login --registry=https://registry.npmjs.org/' hint
                grep -F 'Open a folder with no .npmrc' hint
                [[ $(grep -c 'npm token create' hint) -eq 1 ]]
                line=$(grep -o 'npm token create .*' hint)

                printf '%s\n' registry=https://registry.example.test/ packages-all=true orgs-permission=read-write cidr=10.0.0.0/8 bypass-2fa=true > .npmrc
                npm config ls -l --json | jq -e '.registry == "https://registry.example.test/" and ."packages-all" == true and ."orgs-permission" == "read-write" and .cidr == ["10.0.0.0/8"] and ."bypass-2fa" == true' > /dev/null

                eval "npm config ls -l --json ''${line#npm token create }" > parsed.json
                jq -e '
                  .registry == "https://registry.npmjs.org/"
                  and .name == "npm/publish"
                  and .packages == ["@example/notes"]
                  and ."packages-and-scopes-permission" == "read-write"
                  and .expires == 90
                  and ."packages-all" == false
                  and ."orgs-permission" == null
                  and ."bypass-2fa" == false
                  and all((.cidr // [])[]; . == null)
                ' parsed.json
                touch $out
              '';
          import =
            pkgs.runCommand "sauce-import"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.age
                  pkgs.jq
                  pkgs.sops
                  pkgs.util-linux
                ];
              }
              ''
                export HOME="$TMPDIR/home"
                mkdir -p "$HOME"
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                admin=example/snakeoil/admin.key

                age-keygen -o "$TMPDIR/sops.key" 2> /dev/null
                export SOPS_AGE_KEY_FILE="$TMPDIR/sops.key"
                password=Kq1vT0bWx9Lm4tYcR8zPa2Nd6Hf3Js7Ge5Ub0Wo1Xy
                printf 'ddclient_token: |\n  line one\n  line two\nhedgedoc_db: %s\nport: 8080\nunused: other-value\n' "$password" > plain.yaml
                sops encrypt --age "$(age-keygen -y "$SOPS_AGE_KEY_FILE")" --input-type yaml --output-type yaml plain.yaml > secrets.sops.yaml
                rm plain.yaml
                printf '{\n  "ddclient_token": "ddclient/api-token",\n  "hedgedoc_db": "hedgedoc/db-password"\n}\n' > import.json

                leaks() {
                  if grep -q -e "$password" -e 'line one' -e other-value -e changed "$1"; then
                    echo "a value of the sops file reached the output of sauce" >&2
                    exit 1
                  fi
                }
                sums() { find example -name '*.sauce.yaml' | sort | xargs -r sha256sum; }

                sauce import secrets.sops.yaml import.json --dry-run $flags > out 2>&1
                leaks out
                cat out
                grep -x 'import "ddclient_token" as ddclient/api-token' out
                grep -x 'import "hedgedoc_db" as hedgedoc/db-password' out
                [[ -z $(sums) ]]

                mkdir -p example/secrets/hedgedoc
                chmod 555 example/secrets/hedgedoc
                if sauce import secrets.sops.yaml import.json $flags > out 2>&1; then
                  exit 1
                fi
                leaks out
                cat out
                [[ -z $(sums) ]]
                chmod 755 example/secrets/hedgedoc

                mkdir -p example/secrets/ddclient
                echo untouched > "$TMPDIR/target"
                ln -s "$TMPDIR/target" example/secrets/ddclient/api-token.sauce.yaml.new
                sauce import secrets.sops.yaml import.json $flags > out 2>&1
                leaks out
                cat out
                [[ $(cat "$TMPDIR/target") == untouched ]]
                [[ -L example/secrets/ddclient/api-token.sauce.yaml.new && ! -L example/secrets/ddclient/api-token.sauce.yaml ]]
                printf 'line one\nline two\n' > expected
                sauce get ddclient/api-token --print $flags --identity $admin > actual
                cmp expected actual
                [[ $(sauce get hedgedoc/db-password --print $flags --identity $admin) == "$password" ]]
                sums > before

                printf 'ddclient_token: changed\nhedgedoc_db: changed\n' > plain.yaml
                sops encrypt --age "$(age-keygen -y "$SOPS_AGE_KEY_FILE")" --input-type yaml --output-type yaml plain.yaml > changed.sops.yaml
                rm plain.yaml
                sauce import changed.sops.yaml import.json $flags > out 2>&1
                leaks out
                grep -x 'skip "ddclient_token": ddclient/api-token has a .sauce.yaml file, which sauce keeps, and sauce did not compare the values' out
                grep -x 'skip "hedgedoc_db": hedgedoc/db-password has a .sauce.yaml file, which sauce keeps, and sauce did not compare the values' out
                sums | diff before -

                mkdir -p example/secrets/sso/hedgedoc.sauce.yaml
                printf '{ "unused": "sso/hedgedoc" }\n' > folder.json
                if sauce import secrets.sops.yaml folder.json $flags > out 2>&1; then
                  exit 1
                fi
                leaks out
                cat out
                grep -x 'refuse "unused": .*/example/secrets/sso/hedgedoc.sauce.yaml is not a file' out
                rmdir example/secrets/sso/hedgedoc.sauce.yaml

                { printf '{ "unused": "sso/hedgedoc"'; head -c 1048576 /dev/zero | tr '\0' ' '; printf '}\n'; } > large.json
                if sauce import secrets.sops.yaml large.json --dry-run $flags > out 2>&1; then
                  exit 1
                fi
                leaks out
                cat out
                grep -x 'error: the mapping file large.json is larger than 1048576 bytes' out

                hex=4f2a9c0d7e1b6a35c8f04e92d17b3a6c
                printf '{\n  "port": "kanidm/idm-admin-password",\n  "missing": "sso/hedgedoc",\n  "unused": "sso/miniflux",\n  "hedgedoc_db": "sso/miniflux",\n  "unused": "kanidm/idm-admin-password",\n  "ddclient_token": "Bad Name",\n  "absent": "Bad Name",\n  "stray": "%s",\n  "stray_again": "%s",\n  "clear\\u001b[2J\\nimport hedgedoc_db as sso/hedgedoc": "restic/password"\n}\n' "$hex" "$hex" > bad.json
                if sauce import secrets.sops.yaml bad.json $flags > out 2>&1; then
                  exit 1
                fi
                leaks out
                cat out
                grep -x 'refuse "port": the value is not a string at the top level of the sops file' out
                grep -x 'refuse "missing": the sops file has no such key' out
                grep -x 'refuse "hedgedoc_db": an earlier sops key also maps to sso/miniflux' out
                grep -x 'refuse "unused": the mapping names this sops key twice' out
                grep -x 'refuse "ddclient_token": no machine declares the target' out
                grep -x 'refuse "absent": no machine declares the target' out
                grep -x 'refuse "stray": no machine declares the target' out
                grep -x 'refuse "stray_again": no machine declares the target' out
                grep -xF 'refuse "clear\u{1b}[2J\nimport hedgedoc_db as sso/hedgedoc": the sops file has no such key' out
                if grep -q $'\e' out; then
                  exit 1
                fi
                if grep -q -e 'Bad Name' -e "$hex" out; then
                  exit 1
                fi
                sums | diff before -

                long=$(head -c 100000 /dev/zero | tr '\0' a)
                { printf '{ "%s": "sso/hedgedoc"' "$long"; for i in $(seq 20); do printf ', "k%s": "sso/hedgedoc"' "$i"; done; printf ' }\n'; } > many.json
                if sauce import secrets.sops.yaml many.json $flags > out 2>&1; then
                  exit 1
                fi
                leaks out
                grep -x 'refuse "k20": an earlier sops key also maps to sso/hedgedoc' out
                (( $(wc -c < out) < 200000 ))

                age-keygen -o "$TMPDIR/other.key" 2> /dev/null
                if SOPS_AGE_KEY_FILE="$TMPDIR/other.key" sauce import secrets.sops.yaml import.json $flags > out 2>&1; then
                  exit 1
                fi
                printf 'error: sops decrypt failed with exit status: 128, and sauce does not show its message, which can quote a value\n' | cmp -s - out
                sums | diff before -

                printf '{ "unused": "sso/miniflux", "hedgedoc_db": "kanidm/idm-admin-password" }\n' > full.json
                if sauce import secrets.sops.yaml full.json $flags > /dev/full 2> out; then
                  exit 1
                fi
                leaks out
                cat out
                grep -x 'imported "unused" as sso/miniflux' out
                grep -x 'imported "hedgedoc_db" as kanidm/idm-admin-password' out
                [[ -f example/secrets/sso/miniflux.sauce.yaml && -f example/secrets/kanidm/idm-admin-password.sauce.yaml ]]
                [[ -z $(find example -name '*.new' ! -name api-token.sauce.yaml.new) ]]

                boundFlags="--manifest ${boundManifests 64}"
                rm example/secrets/hedgedoc/db-password.sauce.yaml
                fits=$(head -c 64 /dev/zero | tr '\0' b)
                printf 'fits: %s\nlonger: %sb\n' "$fits" "$fits" > plain.yaml
                sops encrypt --age "$(age-keygen -y "$SOPS_AGE_KEY_FILE")" --input-type yaml --output-type yaml plain.yaml > bound.sops.yaml
                rm plain.yaml
                printf '{ "longer": "hedgedoc/db-password" }\n' > longer.json
                sauce import bound.sops.yaml longer.json $boundFlags 2> out
                cat out
                grep -x 'warning: "longer": the value of hedgedoc/db-password is longer than its bound of 64 bytes; raise maxLength in its declaration to declare it' out
                [[ $(grep '^value: ' example/secrets/hedgedoc/db-password.sauce.yaml | cut -d' ' -f2 | base64 -d | wc -c) -eq 272 ]]
                [[ $(sauce get hedgedoc/db-password --print $boundFlags --identity $admin) == "''${fits}b" ]]
                rm example/secrets/hedgedoc/db-password.sauce.yaml
                printf '{ "fits": "hedgedoc/db-password" }\n' > fits.json
                sauce import bound.sops.yaml fits.json $boundFlags
                [[ $(sauce get hedgedoc/db-password --print $boundFlags --identity $admin) == "$fits" ]]
                printf '%sc' "$fits" | sauce set hedgedoc/db-password $boundFlags --identity $admin 2> out
                grep -x '! the value of hedgedoc/db-password is longer than its bound of 64 bytes; raise maxLength in its declaration to declare it' out
                printf '%s' "$fits" | tr b c | sauce set hedgedoc/db-password $boundFlags --identity $admin
                [[ $(sauce get hedgedoc/db-password --print $boundFlags --identity $admin) == "$(printf '%s' "$fits" | tr b c)" ]]
                sauce rotate hedgedoc/db-password $boundFlags --identity $admin
                [[ $(sauce get hedgedoc/db-password --print $boundFlags --identity $admin) =~ ^[A-Za-z0-9]{40,48}$ ]]
                sauce get hedgedoc/db-password $flags --identity $admin | grep -x 'made by: generator encoding=alphanum min=40 max=48'

                wideFlags="--manifest ${boundManifests 253}"
                file=example/secrets/hedgedoc/db-password.sauce.yaml
                stored() { grep '^value: ' $file | cut -d' ' -f2 | base64 -d | wc -c; }
                [[ $(stored) -eq 272 ]]
                rm $file
                sauce generate $wideFlags
                [[ $(stored) -eq 1040 ]]
                sauce rotate hedgedoc/db-password $wideFlags --identity $admin
                [[ $(stored) -eq 1040 ]]
                [[ $(sauce get hedgedoc/db-password --print $wideFlags --identity $admin) =~ ^[A-Za-z0-9]{40,48}$ ]]

                value=$(sauce get hedgedoc/db-password --print $wideFlags --identity $admin)
                sauce generate $flags --identity $admin < /dev/null > out
                cat out
                if grep -F 'Re-encrypted hedgedoc/db-password' out; then exit 1; fi
                [[ $(stored) -eq 1040 ]]
                [[ $(sauce get hedgedoc/db-password --print $flags --identity $admin) == "$value" ]]

                rm $file
                sauce generate $flags --identity $admin < /dev/null
                [[ $(stored) -eq 272 ]]
                sauce generate $wideFlags --identity $admin < /dev/null > out
                grep -x '✓ Re-encrypted hedgedoc/db-password' out
                [[ $(stored) -eq 1040 ]]

                age-keygen -o "$TMPDIR/second.key" 2> /dev/null
                second=$(age-keygen -y "$TMPDIR/second.key")
                jq --arg key "$second" '.notes.adminRecipients.age += [$key]' ${manifests} > readers.json
                script -qec "sauce generate --manifest $PWD/readers.json --identity $admin" /dev/null <<< $'y\nn\nn\nn\nn\nn\nn\nn\nn\nn' > out
                grep -F "$second" $file
                [[ $(stored) -eq 1040 ]]

                jq '.notes.secrets."hedgedoc/db-password".maxLength = 47' ${manifests} > short.json
                if sauce generate --dry-run --manifest short.json < /dev/null > out 2>&1; then
                  exit 1
                fi
                cat out
                grep -F 'makes values of up to 48 bytes, more than its maxLength of 47' out

                jq '.notes.adminRecipients = { age: [], pgp: [] }' ${manifests} > noadmin.json
                rm example/secrets/ddclient/api-token.sauce.yaml
                if printf token | sauce set ddclient/api-token --manifest noadmin.json > out 2>&1; then
                  exit 1
                fi
                cat out
                grep -x 'error: notes: sauce.adminRecipients.age and sauce.adminRecipients.pgp are both empty, and every secret needs the key of an admin' out
                test ! -e example/secrets/ddclient/api-token.sauce.yaml

                (( $(wc -c < ${certificates}/first.pem) > 252 ))
                { printf 'certificate: |\n'; sed 's/^/  /' ${certificates}/first.pem; } > plain.yaml
                sops encrypt --age "$(age-keygen -y "$SOPS_AGE_KEY_FILE")" --input-type yaml --output-type yaml plain.yaml > cert.sops.yaml
                rm plain.yaml
                printf '{ "certificate": "ddclient/api-token" }\n' > cert.json
                sauce import cert.sops.yaml cert.json $flags
                [[ $(sauce get ddclient/api-token $flags --identity $admin | grep '^expires:') == 'expires: 2031-03-04' ]]
                touch $out
              '';
          symlink =
            pkgs.runCommand "sauce-symlink"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.age
                  pkgs.sops
                  pkgs.util-linux
                ];
              }
              ''
                export HOME="$TMPDIR/home"
                mkdir -p "$HOME"
                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                flags="--manifest ${manifests}"
                export SAUCE_IDENTITY=example/snakeoil/admin.key
                sauce generate $flags

                mv example/secrets/sso "$TMPDIR/elsewhere"
                rm "$TMPDIR/elsewhere/hedgedoc.sauce.yaml"
                ln -s "$TMPDIR/elsewhere" example/secrets/sso
                files() { find "$TMPDIR/elsewhere" -type f | sort | xargs sha256sum; }
                files > before
                refused() {
                  cat out
                  grep -x "$1the folder .*/example/secrets/sso of $2 is a symbolic link" out
                }

                age-keygen -o "$TMPDIR/sops.key" 2> /dev/null
                export SOPS_AGE_KEY_FILE="$TMPDIR/sops.key"
                printf 'hedgedoc: imported-value\nminiflux: imported-value\n' > plain.yaml
                sops encrypt --age "$(age-keygen -y "$SOPS_AGE_KEY_FILE")" --input-type yaml --output-type yaml plain.yaml > secrets.sops.yaml
                rm plain.yaml
                printf '{ "hedgedoc": "sso/hedgedoc", "miniflux": "sso/miniflux" }\n' > import.json
                for dry in --dry-run ""; do
                  if sauce import secrets.sops.yaml import.json $dry $flags > out 2>&1; then
                    exit 1
                  fi
                  refused 'refuse "hedgedoc": ' sso/hedgedoc
                  refused 'refuse "miniflux": ' sso/miniflux
                done

                if printf new-value | sauce set sso/hedgedoc $flags > out 2>&1; then
                  exit 1
                fi
                refused 'error: ' sso/hedgedoc
                if printf new-value | sauce set sso/miniflux $flags > out 2>&1; then
                  exit 1
                fi
                refused 'error: ' sso/miniflux

                echo 'echo "sso/miniflux: edited-value" > "$1"' > editor
                if ${inRuntime} env EDITOR="sh $PWD/editor" sauce edit sso/miniflux $flags > out 2>&1; then
                  exit 1
                fi
                refused 'error: ' sso/miniflux

                if sauce rotate sso/miniflux $flags > out 2>&1; then
                  exit 1
                fi
                refused 'error: ' sso/miniflux

                if sauce generate $flags > out 2>&1; then
                  exit 1
                fi
                refused 'error: ' sso/hedgedoc

                files | diff before -
                touch $out
              '';
          completion =
            pkgs.runCommand "sauce-completion"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.jq
                  pkgs.gitMinimal
                  pkgs.nix
                  pkgs.zsh
                  pkgs.fish
                ];
              }
              ''
                export HOME="$TMPDIR/home" XDG_CACHE_HOME="$TMPDIR/cache"
                mkdir -p "$HOME" bin
                printf '#!/bin/sh\necho "$*" >> %s\nexit 1\n' "$TMPDIR/nix-runs" > bin/nix
                chmod +x bin/nix
                export PATH="$PWD/bin:$PATH"

                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout

                complete() { :; }
                source ${self.packages.${pkgs.stdenv.hostPlatform.system}.sauce}/share/bash-completion/completions/sauce
                candidates() {
                  COMP_WORDS=("$@")
                  COMP_CWORD=$(( $# - 1 ))
                  COMP_TYPE=9
                  COMPREPLY=()
                  _clap_complete_sauce sauce "''${COMP_WORDS[COMP_CWORD]}" 2> /dev/null
                  printf '%s\n' "''${COMPREPLY[@]}"
                }

                [[ $(COMPLETE=bash sauce list --manifest ${manifests} 2> /dev/null | wc -l) -eq 15 ]]

                [[ -z $(candidates sauce get h) ]]
                candidates sauce get --pr | grep -x -- '--print'
                candidates sauce ed | grep -x edit

                mkdir "$TMPDIR/evaluated"
                (
                  cd "$TMPDIR/evaluated"
                  git init -q
                  cat > flake.nix <<'EOF'
                {
                  outputs = { self }: {
                    nixosConfigurations.fixture = {
                      options.sauce = {};
                      config.sauce.manifest = {
                        recipient = "${(manifest "backup").recipient}";
                        adminRecipients = { age = [ "${lib.head (manifest "backup").adminRecipients.age}" ]; pgp = []; };
                        secrets = {
                          "hedgedoc/db-password".file = "secrets/hedgedoc/db-password.sauce.yaml";
                          "hedgedoc/session-secret".file = "secrets/hedgedoc/session-secret.sauce.yaml";
                          "sso/hedgedoc".file = "secrets/sso/hedgedoc.sauce.yaml";
                          "sso/miniflux".file = "secrets/sso/miniflux.sauce.yaml";
                        };
                        read = [];
                      };
                    };
                  };
                }
                EOF
                  git add flake.nix
                  NIX_REMOTE="local?root=$TMPDIR/manifest-store" NIX_CONFIG="experimental-features = nix-command flakes" \
                    PATH="${pkgs.nix}/bin:$PATH" sauce list > /dev/null 2>&1
                  ls "$XDG_CACHE_HOME"/sauce/*.json
                  printf '%s\n' hedgedoc/db-password hedgedoc/session-secret | diff - <(candidates sauce get hedgedoc/)
                  printf '%s\n' hedgedoc/ | diff - <(candidates sauce get h)
                  printf '%s\n' sso/ 'sso/\*' | diff - <(candidates sauce edit s)
                  printf '%s\n' 'sso/\*' sso/hedgedoc sso/miniflux | diff - <(candidates sauce rotate sso/)
                  printf '%s\n' "'sso/hedgedoc" "'sso/miniflux" | diff - <(candidates sauce rotate "'sso/")
                  [[ -z $(candidates sauce remove s) ]]
                )
                rm -r "$XDG_CACHE_HOME/sauce"
                key=$(printf %s "$(pwd -P)" | sha256sum | cut -d' ' -f1)

                sauce generate --manifest ${manifests} > /dev/null
                printf '%s\n' hedgedoc/db-password hedgedoc/session-secret | diff - <(candidates sauce get hedgedoc/)
                printf '%s\n' sso/ 'sso/\*' | diff - <(candidates sauce remove s)
                printf '%s\n' backup/ssh-key | diff - <(candidates sauce expire backup/)
                printf '%s\n' restic/password | diff - <(candidates sauce set restic/)
                printf '%s\n' '"sso/hedgedoc' | diff - <(candidates sauce get '"sso/h')
                printf '%s\n' '"hedgedoc/db-password' '"hedgedoc/session-secret' | diff - <(candidates sauce get '"hed')
                [[ $(_CLAP_IFS=$'\n' _CLAP_COMPLETE_INDEX=2 SAUCE_COMPLETE=zsh sauce -- sauce get '"sso/h') == sso/hedgedoc ]]

                mkdir example/secrets/old
                sed 's|^name: .*|name: old/thing|' example/secrets/sso/hedgedoc.sauce.yaml > example/secrets/old/thing.sauce.yaml
                mkdir -p -m 700 "$XDG_CACHE_HOME/sauce"
                jq '{ key: "unchecked", machines: . }' ${manifests} > "$XDG_CACHE_HOME/sauce/$key.json"
                chmod 600 "$XDG_CACHE_HOME/sauce/$key.json"
                printf '%s\n' old/ 'old/\*' | diff - <(candidates sauce remove o)
                [[ -z $(candidates sauce remove s) ]]
                sed -i 's|^name: .*|name: renamed/x|' example/secrets/sso/hedgedoc.sauce.yaml
                [[ -z $(candidates sauce remove r) ]]
                mkdir .git
                (
                  cd example
                  inner=$(printf %s "$(pwd -P)" | sha256sum | cut -d' ' -f1)
                  jq '{ key: "unchecked", machines: . }' ${manifests} > "$XDG_CACHE_HOME/sauce/$inner.json"
                  chmod 600 "$XDG_CACHE_HOME/sauce/$inner.json"
                  [[ -z $(candidates sauce remove r) ]]
                  mkdir ../other
                  sed 's|^name: .*|name: stray/one|' secrets/sso/miniflux.sauce.yaml > ../other/one.sauce.yaml
                  printf '%s\n' stray/ 'stray/\*' | diff - <(candidates sauce remove st)
                  printf '%s\n' stray/one | diff - <(candidates sauce remove stray/ | grep -v '\\\*')
                  sauce remove stray/one --dry-run --manifest ${manifests} | grep -F one.sauce.yaml
                )
                rm -r "$XDG_CACHE_HOME/sauce"

                zsh -f -c '
                  fpath=(${self.packages.${pkgs.stdenv.hostPlatform.system}.sauce}/share/zsh/site-functions $fpath)
                  autoload -Uz _sauce
                  compdef() { :; }
                  _describe() { print -rl -- "''${(P@)3}"; }
                  words=(sauce edit s)
                  CURRENT=3
                  _sauce
                ' > zsh-out
                printf '%s\n' sso stray 'sso/*' 'stray/*' | diff - zsh-out
                fish -c 'source ${self.packages.${pkgs.stdenv.hostPlatform.system}.sauce}/share/fish/vendor_completions.d/sauce.fish; complete -C "sauce edit s"' > fish-out
                grep -Fx 'sso/*' fish-out

                test ! -e "$TMPDIR/nix-runs"
                touch $out
              '';
          gpg =
            pkgs.runCommand "sauce-gpg"
              {
                nativeBuildInputs = [
                  self.packages.${pkgs.stdenv.hostPlatform.system}.sauce
                  pkgs.age
                  pkgs.jq
                  pkgs.sops
                  (python pkgs)
                ];
              }
              ''
                export HOME="$TMPDIR/home" GNUPGHOME="$TMPDIR/gnupg"
                mkdir -p "$HOME"
                mkdir -m 700 "$GNUPGHOME"
                mkdir bin
                printf '#!/bin/sh\necho "$*" >> %s\nenv | grep -oE "^(SOPS_AGE_KEY|SOPS_AGE_KEY_FILE|SOPS_AGE_KEY_CMD|SAUCE_IDENTITY)=" >> %s\nexec %s "$@"\n' "$TMPDIR/runs" "$TMPDIR/keys" ${pkgs.gnupg}/bin/gpg > bin/gpg
                chmod +x bin/gpg
                export PATH="$PWD/bin:$PATH"

                gpg --batch --passphrase "" --quick-gen-key "throwaway <throwaway@example.invalid>" ed25519 sign never
                fingerprint=$(gpg --with-colons --list-keys throwaway | awk -F: '/^fpr/ { print $10; exit }')
                gpg --batch --passphrase "" --quick-add-key "$fingerprint" cv25519 encr never
                gpg --batch --passphrase "" --quick-gen-key "other <other@example.invalid>" ed25519 sign never
                other=$(gpg --with-colons --list-keys other | awk -F: '/^fpr/ { print $10; exit }')
                gpg --batch --passphrase "" --quick-add-key "$other" cv25519 encr never

                mkdir checkout
                cp -r ${self}/example checkout/
                chmod -R u+w checkout
                cd checkout
                jq --arg key "$fingerprint" 'map_values(.adminRecipients.pgp += [$key])' ${manifests} > gpg.json
                flags="--manifest gpg.json"
                admin=example/snakeoil/admin.key
                file=example/secrets/hedgedoc/db-password.sauce.yaml

                sauce generate $flags
                grep -x "    pgp: $fingerprint" $file
                [[ $(grep -rlx "    pgp: $fingerprint" example/secrets | wc -l) -eq $(find example/secrets -name '*.sauce.yaml' | wc -l) ]]

                : > "$TMPDIR/runs"
                value=$(sauce get hedgedoc/db-password --print $flags --identity $admin)
                [[ $value =~ ^[A-Za-z0-9]{40,48}$ ]]
                test ! -s "$TMPDIR/runs"

                [[ $(sauce get hedgedoc/db-password --print $flags) == "$value" ]]
                grep -- --unwrap "$TMPDIR/runs"

                age-keygen -o "$TMPDIR/sops.key" 2> /dev/null
                printf 'ddclient_token: imported-token\n' > plain.yaml
                sops encrypt --age "$(age-keygen -y "$TMPDIR/sops.key")" --input-type yaml --output-type yaml plain.yaml > secrets.sops.yaml
                rm plain.yaml
                printf '{ "ddclient_token": "ddclient/api-token" }\n' > import.json
                : > "$TMPDIR/runs"
                SOPS_AGE_KEY="$(cat "$TMPDIR/sops.key")" sauce import secrets.sops.yaml import.json --dry-run $flags | grep -x 'import "ddclient_token" as ddclient/api-token'
                test ! -s "$TMPDIR/runs"
                test ! -e example/secrets/ddclient/api-token.sauce.yaml
                SOPS_AGE_KEY="$(cat "$TMPDIR/sops.key")" sauce import secrets.sops.yaml import.json $flags
                grep -- --encrypt "$TMPDIR/runs"
                test ! -s "$TMPDIR/keys"
                grep -x "    pgp: $fingerprint" example/secrets/ddclient/api-token.sauce.yaml
                [[ $(sauce get ddclient/api-token --print $flags) == imported-token ]]

                printf token | sauce set ddclient/api-token $flags
                printf other-token | sauce set ddclient/api-token $flags
                [[ $(sauce get ddclient/api-token --print $flags) == other-token ]]
                [[ $(sauce get ddclient/api-token --print $flags --identity $admin) == other-token ]]

                : > "$TMPDIR/runs"
                sauce list $flags 2> stderr
                grep -F 'are not checked, because no private key of an admin is set' stderr
                sauce status $flags 2> stderr
                grep -F 'are not checked, because no private key of an admin is set' stderr
                SAUCE_IDENTITY=$admin sauce list $flags
                test ! -s "$TMPDIR/runs"

                python ${self}/tools/sauce-decrypt.py $file $admin --print | grep -x "value: $value"

                python -c 'import sys; from pathlib import Path; p = Path(sys.argv[1]); s = p.read_text(); i = s.index("      - X25519 "); j = s.index("\n", i) - 1; p.write_text(s[:j] + ("A" if s[j] != "A" else "Q") + s[j + 1:])' $file
                : > "$TMPDIR/runs"
                [[ $(SAUCE_IDENTITY=$admin SOPS_AGE_KEY_FILE="$TMPDIR/sops.key" SOPS_AGE_KEY_CMD="cat $admin" sauce get hedgedoc/db-password --print $flags) == "$value" ]]
                grep -- --unwrap "$TMPDIR/runs"
                test ! -s "$TMPDIR/keys"

                hostile=$(head -c 16 /dev/urandom | gpg --no-options --batch --trust-model always --compress-algo none --no-literal --recipient "$other" --encrypt | base64 -w 0 | tr -d =)
                python -c 'import sys; from pathlib import Path; p = Path(sys.argv[1]); s = p.read_text(); i = s.index("    pgp: " + sys.argv[2]); i = s.index("    wrap: ", i) + len("    wrap: "); j = s.index("\n", i); p.write_text(s[:i] + sys.argv[3] + s[j:])' example/secrets/sso/hedgedoc.sauce.yaml "$fingerprint" "$hostile"
                : > "$TMPDIR/runs"
                if sauce get sso/hedgedoc --print $flags 2> stderr; then
                  exit 1
                fi
                grep -F "the wrap is not for one encryption key of $fingerprint" stderr
                [[ $(grep -- --unwrap "$TMPDIR/runs" | grep -vc -- --list-only) -eq 0 ]]

                hostile=$(head -c 16 /dev/urandom \
                  | gpg --no-options --batch --pinentry-mode loopback --passphrase hunter2 --compress-algo none --symmetric \
                  | gpg --no-options --batch --trust-model always --compress-algo none --no-literal --recipient "$fingerprint" --encrypt \
                  | base64 -w 0 | tr -d =)
                python -c 'import sys; from pathlib import Path; p = Path(sys.argv[1]); s = p.read_text(); i = s.index("    pgp: " + sys.argv[2]); i = s.index("    wrap: ", i) + len("    wrap: "); j = s.index("\n", i); p.write_text(s[:i] + sys.argv[3] + s[j:])' example/secrets/sso/miniflux.sauce.yaml "$fingerprint" "$hostile"
                if sauce get sso/miniflux --print $flags 2> stderr; then
                  exit 1
                fi
                grep -F "gpg did not give a file key of 16 bytes" stderr

                gpg --batch --passphrase "" --quick-add-key "$fingerprint" cv25519 encr never
                subkey=$(gpg --with-colons --list-keys throwaway | awk -F: '/^sub/ { seen = 1; next } seen && /^fpr/ { print $10; exit }')
                jq --arg key "$subkey" 'map_values(.adminRecipients.pgp += [$key])' ${manifests} > subkey.json
                subflags="--manifest subkey.json"
                subfile=example/secrets/ddclient/api-token.sauce.yaml
                printf subkey-token | sauce set ddclient/api-token --yes $subflags --identity $admin
                grep -x "    pgp: $subkey" $subfile
                if grep -x "    pgp: $fingerprint" $subfile; then
                  exit 1
                fi
                [[ $(sauce get ddclient/api-token --print $subflags) == subkey-token ]]

                sauce status $subflags --identity $admin > status
                if grep -E '^. ddclient/api-token ' status; then
                  exit 1
                fi
                grep -E '^! backup/ssh-key +readers changed +sauce generate$' status
                sauce list $subflags --identity $admin > list
                grep -E '^ddclient/api-token .* ✓$' list
                packets=$(python -c 'import base64, sys; from pathlib import Path; s = Path(sys.argv[1]).read_text(); i = s.index("    pgp: " + sys.argv[2]); i = s.index("    wrap: ", i) + len("    wrap: "); w = s[i:s.index("\n", i)]; sys.stdout.buffer.write(base64.b64decode(w + "=" * (-len(w) % 4)))' $subfile "$subkey" | gpg --list-packets 2> /dev/null || true)
                grep -F "keyid $(printf %s "$subkey" | cut -c25-40)" <<< "$packets"

                gpg --batch --passphrase "" --quick-add-adsk "$other" "$subkey"
                [[ $(sauce get ddclient/api-token --print $subflags) == subkey-token ]]

                second=$(gpg --with-colons --list-keys throwaway | awk -F: '/^sub/ { seen = 1; next } seen && /^fpr/ { last = $10; seen = 0 } END { print last }')
                [[ $second != "$subkey" ]]
                hostile=$(head -c 16 /dev/urandom | gpg --no-options --batch --trust-model always --compress-algo none --no-literal --recipient "$second!" --encrypt | base64 -w 0 | tr -d =)
                python -c 'import sys; from pathlib import Path; p = Path(sys.argv[1]); s = p.read_text(); i = s.index("    pgp: " + sys.argv[2]); i = s.index("    wrap: ", i) + len("    wrap: "); j = s.index("\n", i); p.write_text(s[:i] + sys.argv[3] + s[j:])' $subfile "$subkey" "$hostile"
                if sauce get ddclient/api-token --print $subflags 2> stderr; then
                  exit 1
                fi
                grep -F "the wrap is not for one encryption key of $subkey" stderr

                absent=0123456789ABCDEF0123456789ABCDEF01234567
                jq --arg key "$absent" 'map_values(.adminRecipients.pgp += [$key])' ${manifests} > absent.json
                if printf token | sauce set ddclient/api-token --yes --manifest absent.json --identity $admin 2> stderr; then
                  exit 1
                fi
                grep -F "$absent is not in the keyring of gpg; import the public key with \`gpg --import\`" stderr

                gpg --batch --passphrase "" --quick-add-key "$fingerprint" cv25519 encr never
                expired=$(gpg --with-colons --list-keys throwaway | awk -F: '/^sub/ { seen = 1; next } seen && /^fpr/ { last = $10; seen = 0 } END { print last }')
                gpg --batch --passphrase "" --quick-set-expire "$fingerprint" seconds=1 "$expired"
                sleep 2
                jq --arg key "$expired" 'map_values(.adminRecipients.pgp += [$key])' ${manifests} > expired.json
                if printf token | sauce set ddclient/api-token --yes --manifest expired.json --identity $admin 2> stderr; then
                  exit 1
                fi
                grep -F "$expired is a subkey, so gpg encrypts to that subkey alone" stderr
                grep -F "check that $fingerprint is its primary key" stderr
                ${pkgs.gnupg}/bin/gpgconf --kill gpg-agent
                touch $out
              '';
        }
        // lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
          vm =
            (import ./nix/vm-test.nix {
              inherit pkgs;
              sauce = self;
              sealed = pkgs.callPackage ./nix/seal.nix {
                sauce = self.packages.${pkgs.stdenv.hostPlatform.system}.sauce;
              };
              machines = example;
            }).overrideTestDerivation
              { requiredSystemFeatures = [ "nixos-test" ]; };
        }
      );
    };
}
