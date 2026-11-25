{ config, pkgs, ... }:
let
  token = config.sauce.secrets."telegram/bot-token".path;
in
{
  sauce.secrets."telegram/bot-token".issuer.type = "telegram-bot-token";

  systemd.services.restic-check.onFailure = [ "telegram-alert.service" ];

  # The token is a part of the address, so curl reads the address from a pipe to keep it out of the process list.
  systemd.services.telegram-alert = {
    path = [ pkgs.curl ];
    script = ''
      curl --fail --silent \
        --config <(printf 'url = "https://api.telegram.org/bot%s/sendMessage"\n' "$(cat ${token})") \
        --data chat_id=-1001234567890 \
        --data-urlencode "text=restic check failed on ${config.networking.hostName}"
    '';
  };
}
