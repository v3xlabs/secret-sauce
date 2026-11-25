{ config, pkgs, ... }:
let
  askpass = pkgs.writeShellScript "github-askpass" ''
    cat ${config.sauce.secrets."mirror/github-token".path}
  '';
in
{
  sauce.secrets."mirror/github-token".issuer = {
    type = "github-pat";
    account = "example";
    repositories = [ "notes" ];
    permissions.contents = "read";
    days = 90;
  };

  systemd.services.mirror-notes-repo = {
    startAt = "daily";
    path = [ pkgs.git ];
    environment.GIT_ASKPASS = askpass;
    script = ''
      if [ ! -d /srv/mirror/notes.git ]; then
        git clone --mirror https://x-access-token@github.com/example/notes.git /srv/mirror/notes.git
      fi
      git -C /srv/mirror/notes.git remote update --prune
    '';
  };
}
