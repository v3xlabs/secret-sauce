{ config, ... }:
{
  sauce.secrets."cloudflare/admin-token".note =
    "Cloudflare API token from the Create additional tokens template, which makes acme/cloudflare-token.";

  sauce.secrets."acme/cloudflare-token".issuer = {
    type = "cloudflare-token";
    credential.secret = "cloudflare/admin-token";
    zones = [ "023e105f4ecef8ad9ca31a8372d0c353" ];
    permissions = [
      "Zone Read"
      "DNS Write"
    ];
    days = 90;
  };

  security.acme.certs."example.com" = {
    domain = "*.example.com";
    dnsProvider = "cloudflare";
    credentialFiles.CF_DNS_API_TOKEN_FILE = config.sauce.secrets."acme/cloudflare-token".path;
  };
}
