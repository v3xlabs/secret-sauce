# The issuer of `homeassistant/token` that the `issuers` check of the flake declares on notes, next to `homeassistant/url`, a secret that holds the address.
{
  type = "home-assistant-token";
  url = {
    secret = "homeassistant/url";
  };
  days = 3650;
}
