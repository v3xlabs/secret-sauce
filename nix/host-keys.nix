openssh:
let
  startsWith = prefix: path: builtins.substring 0 (builtins.stringLength prefix) path == prefix;
  # A Nix path or a string with store context copies the key into the store once it is read as a string, so test those first.
  usable =
    key:
    builtins.isString key.path
    && !builtins.hasContext key.path
    && startsWith "/" key.path
    && !startsWith "${builtins.storeDir}/" key.path;
  # A key that sauce delivers cannot open the files that deliver it.
  inSauce =
    path:
    builtins.any (dir: startsWith dir path) [
      "/run/sauce/"
      "/run/sauce.d/"
      "/run/sauce-for-users/"
      "/run/sauce-for-users.d/"
    ];
  keys = if openssh.enable || openssh.generateHostKeys then openssh.hostKeys else [ ];
  ed25519 = builtins.filter (entry: (entry.key.type or null) == "ed25519") (
    builtins.genList (index: {
      position = index + 1;
      key = builtins.elemAt keys index;
    }) (builtins.length keys)
  );
in
{
  paths = map (entry: entry.key.path) (
    builtins.filter (entry: usable entry.key && !inSauce entry.key.path) ed25519
  );
  # Named by position and never printed, because a key pasted where its path belongs would show in the output of every build.
  warnings = map (
    entry:
    "services.openssh.hostKeys entry ${toString entry.position} is an ed25519 key whose path is not an absolute path outside the Nix store given as a plain string, so sauce.age.sshKeyPaths leaves it out. Give its path on the machine as a plain string."
  ) (builtins.filter (entry: !usable entry.key) ed25519);
}
