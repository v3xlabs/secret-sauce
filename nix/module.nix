{
  config,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.sauce;
  users = config.users.users;

  optional =
    type: description:
    mkOption {
      type = types.nullOr type;
      default = null;
      inherit description;
    };

  # Use plain machine paths so key files cannot become Nix store inputs.
  keyPath = types.addCheck types.externalPath (
    path: !builtins.hasContext path && !lib.hasPrefix "${builtins.storeDir}/" path
  );

  textRecipeOptions = {
    encoding = optional types.str "The encoding of the value: `alphanum`, `hex`, `base64`, `base64url`, `digits` or `raw`.";
    min = optional types.ints.positive "The least length of the value in characters, with its `prefix`.";
    max = optional types.ints.positive "The largest length of the value in characters, with its `prefix`.";
    bytes = optional types.ints.positive "The fixed number of random bytes before `hex`, `base64` or `base64url` encoding, instead of `min` and `max`. `raw` takes only `bytes`, and writes them as they are, with no `prefix`. The `prefix` comes before them and is not one of them.";
    prefix = optional types.str "A fixed text that starts the value, for a service whose tokens have a known shape, such as `tk_` for ntfy. `min` and `max` count it, so it must be shorter than `min`. It counts toward `maxLength` and the padding step.";
  };

  generator = types.submodule {
    options = textRecipeOptions // {
      keypair = optional types.str "The type of a key pair: `ssh-ed25519`, or `wireguard` for a private key as `wg genkey` prints it with its public key as `wg pubkey` prints it.";
    };
  };

  once = types.submodule { options = textRecipeOptions; };

  issuer = types.submodule {
    freeformType = (pkgs.formats.json { }).type;
    options = {
      type = mkOption {
        type = types.str;
        description = "The plugin that knows the provider of the token, such as `github-pat`.";
      };
      days = optional (types.ints.between 1 65535) "The lifetime of the token in days, which `sauce set` stores as its expiry when the provider gives none.";
    };
  };

  derive = types.submodule {
    options = {
      scheme = mkOption {
        type = types.enum [ "bcrypt" ];
        description = "The hash of each password. `bcrypt` writes `$2b$` hashes, as `htpasswd -B` does, and takes a password of at most 72 bytes.";
      };
      htpasswd = mkOption {
        type = types.attrsOf types.str;
        description = "The secret that holds the password of each user, by user name. `sauce` writes a `user:hash` line for each user whose password has a value, in the same write as the password. A user is visible ASCII with no `:`, and does not start with `#`.";
      };
    };
  };

  delivery = own: path: {
    owner = mkOption {
      type = types.str;
      default = "root";
      description = "The owner of the file on the machine.";
    };
    group = mkOption {
      type = types.str;
      default = users.${own.owner}.group;
      defaultText = lib.literalExpression "config.users.users.\${owner}.group";
      description = "The group of the file on the machine.";
    };
    mode = mkOption {
      type = types.str;
      default = "0400";
      description = "The mode of the file on the machine, in octal.";
    };
    restartUnits = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "The units that restart when the file changes.";
    };
    reloadUnits = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "The units that reload when the file changes.";
    };
    path = mkOption {
      type = types.str;
      readOnly = true;
      default = path;
      description = "Where the file is on the machine.";
    };
  };

  secret = types.submodule (
    { name, config, ... }:
    {
      options = {
        generator = optional generator "How `sauce` makes the value, and makes it again on `sauce rotate`.";
        once = optional once "How `sauce` makes the value one time.";
        issuer = optional issuer "The provider that issues the value, and what the token needs. A set `{ secret = \"<name>\"; }` anywhere inside refers to another secret, `sauce` refuses one at a key where the plugin reads none, and `sauce set` asks first for one that has no value.";
        derive = optional derive "How `sauce` makes the value from other secrets, which it writes again in the same write as each of them.";
        maxLength = optional (types.ints.between 1 65532) "The maximum length in bytes of the value, which sets its padding step. A longer value that you bring yourself gets a warning and the larger step that holds it. With `generator` or `once` it must hold the longest value that they make.";
        note = optional types.str "Text that `sauce` shows next to the secret.";
        file = optional types.path "The `.sauce.yaml` file of the secret.";
        neededForUsers = mkOption {
          type = types.bool;
          default = false;
          description = "Install the secret before NixOS makes users and groups, for example for `users.users.<name>.hashedPasswordFile`.";
        };
      }
      // delivery config (
        if config.neededForUsers then "/run/sauce-for-users/${name}" else "/run/sauce/${name}"
      );
    }
  );

  template = types.submodule (
    { name, config, ... }:
    {
      options = {
        content = mkOption {
          type = types.str;
          description = "The text of the file, with `sauce.placeholder.<name>` where a value goes.";
        };
      }
      // delivery config "/run/sauce/rendered/${name}";
    }
  );

  sauceFile =
    name: secret:
    if secret.file != null then
      if builtins.match ".+\\.sauce\\.yaml" (baseNameOf (toString secret.file)) != null then
        secret.file
      else
        throw "sauce.secrets.\"${name}\" sets `file` to ${toString secret.file}, which must end in .sauce.yaml."
    else if cfg.defaultDir != null then
      cfg.defaultDir + "/${name}.sauce.yaml"
    else
      null;

  inSource = "${lib.escapeRegex builtins.storeDir}/[^/]+/(.+)";

  fileOf =
    name: secret:
    let
      declared =
        if sauceFile name secret != null then
          sauceFile name secret
        else
          throw "sauce.secrets.\"${name}\" has no file, and sauce.defaultDir is not set.";
      # Adding to /. normalizes ".." as Nix does for a path; a string keeps it.
      file = toString (/. + builtins.unsafeDiscardStringContext (toString declared));
      relative = builtins.match inSource file;
    in
    if relative == null then
      throw "sauce.secrets.\"${name}\" has the file ${file}, which is not in the source of a flake. Evaluate the machine from its flake, and give the file as a path such as ./${name}.sauce.yaml."
    else
      lib.head relative;

  present = lib.filterAttrs (_: value: value != null);

  prefixLength = recipe: if recipe.prefix == null then 0 else lib.stringLength recipe.prefix;

  longestOf =
    recipe:
    let
      text = [
        "alphanum"
        "hex"
        "base64"
        "base64url"
        "digits"
      ];
      bits =
        if recipe.encoding == null then
          null
        else
          {
            hex = 4;
            base64 = 6;
            base64url = 6;
            raw = 8;
          }
          .${recipe.encoding} or null;
      characters = (recipe.bytes * 8 + bits - 1) / bits;
      prefix = prefixLength recipe;
    in
    if (recipe.keypair or null) != null then
      # `ED25519_BYTES` and `WIREGUARD_BYTES` in `crates/sauce/src/manifest/recipe.rs`.
      if
        recipe.encoding == null
        && recipe.min == null
        && recipe.max == null
        && recipe.prefix == null
        && recipe.bytes == null
      then
        {
          ssh-ed25519 = 387;
          wireguard = 44;
        }
        .${recipe.keypair} or null
      else
        null
    else if
      recipe.min != null
      && recipe.max != null
      && recipe.bytes == null
      && recipe.min <= recipe.max
      && lib.elem recipe.encoding text
    then
      recipe.max
    else if recipe.min == null && recipe.max == null && recipe.bytes != null && bits != null then
      prefix + (if recipe.encoding == "base64" then (characters + 3) / 4 * 4 else characters)
    else
      null;

  defines =
    name: secret:
    !(lib.elem name cfg.read)
    || lib.any (field: secret.${field} != null) [
      "generator"
      "once"
      "issuer"
      "maxLength"
      "note"
      "file"
      "derive"
    ];

  manifestOf =
    name: secret:
    let
      recipe = if secret.generator != null then secret.generator else secret.once;
      longest = if recipe == null then null else longestOf recipe;
      # Equals `Derive::bound` in `crates/sauce/src/derive/mod.rs`, with 60 bytes for a bcrypt hash.
      derived = lib.foldl' (sum: user: sum + lib.stringLength user + 62) 0 (
        lib.attrNames secret.derive.htpasswd
      );
      badUsers = lib.filter (user: builtins.match "[!\"$-9;-~][!-9;-~]*" user == null) (
        lib.attrNames secret.derive.htpasswd
      );
    in
    if secret.generator != null && secret.once != null then
      throw "sauce.secrets.\"${name}\" sets both generator and once, and a secret can have one of them or neither."
    else if secret.issuer != null && recipe != null then
      throw "sauce.secrets.\"${name}\" sets issuer and ${
        if secret.generator != null then "generator" else "once"
      }, and a value that a provider issues is not one that sauce makes."
    else if secret.derive != null && (recipe != null || secret.issuer != null) then
      throw "sauce.secrets.\"${name}\" sets derive and also generator, once or issuer, and sauce writes a derived value from its passwords."
    else if secret.derive != null && secret.derive.htpasswd == { } then
      throw "sauce.secrets.\"${name}\" derives an htpasswd file with no user."
    else if secret.derive != null && badUsers != [ ] then
      throw "sauce.secrets.\"${name}\" has the htpasswd user ${builtins.toJSON (lib.head badUsers)}, and a user is visible ASCII with no `:` that does not start with `#`."
    else if
      recipe != null
      && recipe.encoding == "raw"
      && (
        recipe.min != null
        || recipe.max != null
        || recipe.prefix != null
        || recipe.bytes == null
        || recipe.bytes > 65532
      )
    then
      throw "sauce.secrets.\"${name}\" has the encoding raw, which takes `bytes` of at most 65532 and no `min`, `max` or `prefix`."
    else if recipe != null && recipe.min != null && prefixLength recipe >= recipe.min then
      throw "sauce.secrets.\"${name}\" has a prefix of ${toString (prefixLength recipe)} bytes and a min of ${toString recipe.min}, and min and max count the prefix, so no random characters are left."
    else if secret.maxLength != null && longest != null && longest > secret.maxLength then
      throw "sauce.secrets.\"${name}\" makes values of up to ${toString longest} bytes, more than its maxLength of ${toString secret.maxLength}."
    else if secret.derive != null && secret.maxLength != null && derived > secret.maxLength then
      throw "sauce.secrets.\"${name}\" makes values of up to ${toString derived} bytes, more than its maxLength of ${toString secret.maxLength}."
    # `LARGEST` in `crates/sauce/src/manifest/recipe.rs`.
    else if secret.derive != null && derived > 65532 then
      throw "sauce.secrets.\"${name}\" makes values of up to ${toString derived} bytes, more than the 65532 bytes that a file holds."
    else
      present {
        file = fileOf name secret;
        generator = if secret.generator == null then null else present secret.generator;
        once = if secret.once == null then null else present secret.once;
        issuer =
          if secret.issuer == null then
            null
          else
            lib.filterAttrs (key: value: key != "days" || value != null) secret.issuer;
        inherit (secret) derive maxLength note;
      };

  forUsers = lib.filterAttrs (_: secret: secret.neededForUsers) cfg.secrets;
  regular = lib.filterAttrs (_: secret: !secret.neededForUsers) cfg.secrets;

  hostKeys = import ./host-keys.nix config.services.openssh;

  # `<link>.lock` lies outside the mount, because its inode must outlive the mount it guards.
  withTools = link: script: ''
    (
      # Activation runs without errexit, so a failed mount would write plaintext to /run.
      set -e
      PATH=${
        lib.makeBinPath [
          pkgs.acl
          pkgs.coreutils
          pkgs.util-linux
          config.systemd.package
        ]
      }:$PATH
      (umask 077 && : >> ${link}.lock)
      exec 9< ${link}.lock
      flock 9
      ${script}
    )
  '';

  install =
    link: secrets: templates:
    let
      deliveryOf = name: own: {
        inherit name;
        inherit (own)
          owner
          group
          mode
          restartUnits
          reloadUnits
          ;
      };
      storeFile =
        name: secret:
        let
          file = sauceFile name secret;
        in
        if file == null || (lib.isPath file && !builtins.pathExists file) then null else "${file}";
      json = pkgs.writeText "sauce-install.json" (
        builtins.toJSON {
          inherit (cfg) identityFile;
          inherit (cfg.age) sshKeyPaths;
          inherit link;
          mountPoint = "${link}.d";
          secrets = lib.mapAttrsToList (
            name: secret:
            deliveryOf name secret
            // {
              file = storeFile name secret;
              placeholder = cfg.placeholder.${name};
            }
          ) secrets;
          templates = lib.mapAttrsToList (
            name: template: deliveryOf name template // { inherit (template) content; }
          ) templates;
        }
      );
    in
    withTools link ''
      mkdir -p ${link}.d
      fstype=$(findmnt -n -o FSTYPE --mountpoint ${link}.d || true)
      case "$fstype" in
        "") mount -t tmpfs -o size=16m,noswap,nodev,nosuid,noexec,mode=0751 none ${link}.d ;;
        tmpfs)
          options=",$(findmnt -n -o OPTIONS --mountpoint ${link}.d),"
          for option in noswap nodev nosuid noexec; do
            case "$options" in
              *",$option,"*) ;;
              *) echo "${link}.d is a tmpfs without $option, so run umount --lazy ${link}.d or reboot, and the next activation mounts it with every option" >&2; exit 1 ;;
            esac
          done
          ;;
        ramfs) echo "reboot to move ${link}.d to a tmpfs" >&2; exit 1 ;;
        *) echo "${link}.d is a mount of $fstype, and sauce-install needs a tmpfs there" >&2; exit 1 ;;
      esac
      # Numeric ids, because the activation for neededForUsers runs before /etc/passwd has root.
      access=$(stat -c '%a %u %g' ${link}.d)
      if [ "$access" != "751 0 0" ]; then
        echo "${link}.d has the mode, uid and gid $access, and sauce-install needs 751 0 0" >&2
        exit 1
      fi
      # A default ACL gives other users access that the file mode does not take away.
      if ! acl=$(getfacl --absolute-names --skip-base ${link}.d); then
        echo "cannot read the ACL of ${link}.d, so sauce-install does not use it" >&2
        exit 1
      fi
      if [ -n "$acl" ]; then
        echo "${link}.d has an ACL, and sauce-install needs one without, so run umount --lazy ${link}.d or reboot" >&2
        exit 1
      fi
      # A zero limit tells systemd-coredump not to keep decrypted values.
      ulimit -c 0
      SAUCE_LOCK_FD=9 ${pkgs.callPackage ./sauce-install.nix { }}/bin/sauce-install ${json}
    '';

  # Detach even if a service still holds an old secret file open.
  remove =
    link:
    withTools link ''
      if mountpoint -q ${link}.d; then
        case "$(readlink ${link})" in
          ${link}.d/*)
            umount --lazy ${link}.d
            rm ${link}
            rmdir ${link}.d
            ;;
        esac
      fi
    '';
in
{
  options.sauce = {
    secrets = mkOption {
      type = types.attrsOf secret;
      default = { };
      description = "The secrets of this machine, by name.";
    };

    read = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Names of secrets that a module on another machine defines and this machine reads.";
    };

    templates = mkOption {
      type = types.attrsOf template;
      default = { };
      description = "Files made from secrets and plain text, by name.";
    };

    placeholder = mkOption {
      type = types.attrsOf types.str;
      readOnly = true;
      description = "The text that stands for a secret in `content` of a template, by name.";
    };

    defaultDir = optional types.path "The directory of the `.sauce.yaml` file of each secret that has no `file`.";

    recipient = mkOption {
      type = types.str;
      description = "The public key of this machine, as an `age1...` recipient or as the `ssh-ed25519 AAAA...` line of its ssh public key, which `sauce` converts to the `age1...` recipient that `ssh-to-age` prints for it.";
    };

    adminRecipients = {
      age = mkOption {
        type = types.listOf (types.strMatching "age1[a-z0-9]+");
        default = [ ];
        description = "Your own age recipients, which read every secret of this machine. Every kind of age recipient starts with `age1` and goes here.";
      };
      pgp = mkOption {
        type = types.listOf (types.strMatching "[0-9A-F]{40}");
        default = [ ];
        description = "The fingerprints of your own GPG keys, as 40 upper case hex characters, which read every secret of this machine. A fingerprint is the one of a primary key or of a subkey, as in `.sops.yaml`.";
      };
    };

    identityFile = optional keyPath "The path of the age identity of this machine, on the machine, as `age-keygen` writes it. `sauce-install` opens a file with this key or with a key of `age.sshKeyPaths`. It is a string outside the Nix store with no store context, and the evaluation refuses a Nix path, a store path or a string that refers to the store. At activation, `sauce-install` refuses a key that is not a regular file of root with no permission for its group and other users.";

    age.sshKeyPaths = mkOption {
      type = types.listOf keyPath;
      default = hostKeys.paths;
      defaultText = lib.literalMD "The ed25519 keys of {option}`services.openssh.hostKeys`, when openssh is enabled";
      description = "The paths of ssh keys of this machine, on the machine, as in `sops.age.sshKeyPaths` of sops-nix. `sauce-install` converts each ed25519 key to an age identity in memory, so a file for the `age1...` recipient that `ssh-to-age` prints from its public key opens. It skips a key that it cannot read or that is not an ed25519 key, with a warning that names the path. A path is a string outside the Nix store with no store context, as for `identityFile`.";
    };

    manifest = mkOption {
      type = types.raw;
      readOnly = true;
      description = "The JSON value that `sauce generate` reads for this machine.";
    };
  };

  config = {
    sauce = {
      secrets = lib.genAttrs cfg.read (_: { });

      placeholder = lib.mapAttrs (
        name: _: "<SAUCE:${builtins.hashString "sha256" name}:PLACEHOLDER>"
      ) cfg.secrets;

      manifest = {
        inherit (cfg) recipient;
        adminRecipients =
          if cfg.adminRecipients.age == [ ] && cfg.adminRecipients.pgp == [ ] then
            throw "sauce.adminRecipients.age and sauce.adminRecipients.pgp are both empty, and every secret needs the key of an admin."
          else
            cfg.adminRecipients;
        secrets = lib.mapAttrs manifestOf (lib.filterAttrs defines cfg.secrets);
        read = lib.attrNames (lib.filterAttrs (name: secret: !defines name secret) cfg.secrets);
      };
    };

    inherit (hostKeys) warnings;

    assertions =
      lib.mapAttrsToList (name: secret: {
        assertion = secret.owner == "root" && secret.group == "root";
        message = "sauce.secrets.\"${name}\" sets neededForUsers, so its owner and group must be root, because no other user exists yet.";
      }) forUsers
      ++ lib.mapAttrsToList (
        name: secret:
        let
          file = sauceFile name secret;
          relative = builtins.match inSource (toString file);
        in
        if file == null then
          {
            assertion = false;
            message =
              "sauce.secrets.\"${name}\" has no file, because it sets no `file` and sauce.defaultDir is not set. "
              + (
                if defines name secret then
                  "Set sauce.defaultDir, or `file` of the secret."
                else
                  "Set sauce.defaultDir to the folder of the .sauce.yaml files, because this machine only reads the secret."
              );
          }
        else
          {
            assertion = !(lib.isPath file && !builtins.pathExists file);
            message = "sauce.secrets.\"${name}\" has no file at ${
              if relative == null then toString file else lib.head relative
            }. Run `sauce generate` to make it, or `sauce import` or `sauce set ${name}` to keep a value that you have, and then `git add` the file, because a flake in git does not see a file that git does not track.";
          }
      ) cfg.secrets
      ++ lib.mapAttrsToList (name: _: {
        assertion = builtins.match "[a-z0-9][a-z0-9._-]*(/[a-z0-9][a-z0-9._-]*)*" name != null;
        message = "sauce.templates.\"${name}\" has a name that sauce-install refuses. A name is segments of `a-z`, `0-9`, `.`, `_` and `-` that start with `a-z` or `0-9` and that a `/` separates.";
      }) cfg.templates
      ++ [
        {
          assertion =
            cfg.secrets == { } && cfg.templates == { }
            || lib.versionAtLeast config.boot.kernelPackages.kernel.version "6.4";
          message = "sauce keeps secrets on a tmpfs with noswap, which needs Linux 6.4 or later, and this machine boots Linux ${config.boot.kernelPackages.kernel.version}. Set boot.kernelPackages to a newer kernel.";
        }
        {
          assertion =
            cfg.secrets == { } && cfg.templates == { } || cfg.identityFile != null || cfg.age.sshKeyPaths != [ ];
          message = "This machine has no key for sauce-install, because sauce.identityFile is not set and sauce.age.sshKeyPaths is empty. Set one of them, or enable services.openssh, which puts its ed25519 host key in sauce.age.sshKeyPaths.";
        }
      ];

    systemd.services.sauce-install = lib.mkIf (regular != { } || cfg.templates != { }) {
      description = "Install the secrets of sauce";
      wantedBy = [ "sysinit.target" ];
      requiredBy = [ "sysinit-reactivation.target" ];
      # The owners of the files exist only after these units, with systemd-sysusers or userborn.
      after = [
        "local-fs.target"
        "systemd-sysusers.service"
        "userborn.service"
      ];
      before = [
        "sysinit.target"
        "sysinit-reactivation.target"
        "shutdown.target"
      ];
      conflicts = [ "shutdown.target" ];
      unitConfig = {
        DefaultDependencies = false;
        RequiresMountsFor = lib.optional (cfg.identityFile != null) cfg.identityFile;
        # A skipped key's mount must not stop the run, so it is Wants, not Requires.
        WantsMountsFor = cfg.age.sshKeyPaths;
      };
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = install "/run/sauce" regular cfg.templates;
    };

    system.activationScripts = lib.mkMerge [
      {
        sauceForUsers = lib.stringAfter [ "specialfs" ] (
          if forUsers == { } then
            remove "/run/sauce-for-users"
          else
            install "/run/sauce-for-users" forUsers { }
        );
      }
      (lib.mkIf (forUsers != { }) { users.deps = [ "sauceForUsers" ]; })
      (lib.mkIf (regular == { } && cfg.templates == { }) {
        sauce = lib.stringAfter [ "specialfs" ] (remove "/run/sauce");
      })
    ];
  };
}
