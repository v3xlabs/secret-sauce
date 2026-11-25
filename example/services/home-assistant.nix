{ config, pkgs, ... }:
let
  inherit (config.sauce) secrets;
in
{
  sauce.secrets."home-assistant/url".note =
    "The address of Home Assistant, such as https://home.example.com:8123";

  sauce.secrets."home-assistant/token".issuer = {
    type = "home-assistant-token";
    url.secret = "home-assistant/url";
    days = 3650;
  };

  # curl reads the address and the header from a pipe, so neither shows in the process list.
  # The address loses its query, its fragment and its trailing slashes, as sauce reads it.
  systemd.services.disk-sensor = {
    startAt = "hourly";
    path = [
      pkgs.coreutils
      pkgs.curl
    ];
    script = ''
      url=$(cat ${secrets."home-assistant/url".path})
      url=''${url%%[?#]*}
      while [[ $url == */ ]]; do url=''${url%/}; done
      url=''${url//\\/\\\\}
      url=''${url//\"/\\\"}
      free=$(df --output=avail -BG / | tail -n 1 | tr -dc 0-9)
      curl --fail --silent \
        --config <(printf 'url = "%s/api/states/sensor.notes_disk_free"\nheader = "Authorization: Bearer %s"\n' "$url" "$(cat ${secrets."home-assistant/token".path})") \
        --json "{\"state\": $free, \"attributes\": {\"unit_of_measurement\": \"GiB\"}}"
    '';
  };
}
