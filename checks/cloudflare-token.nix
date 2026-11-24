# The issuer of `cloudflare/acme` that the `issuers` check of the flake declares on notes.
{
  type = "cloudflare-token";
  zones = [ "023e105f4ecef8ad9ca31a8372d0c353" ];
  permissions = [
    "Zone Read"
    "DNS Write"
  ];
  ips = [ "203.0.113.4/32" ];
  days = 90;
}
