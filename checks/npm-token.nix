# The issuer of `npm/publish` that the `npm-token` check of the flake declares on notes.
{
  type = "npm-token";
  packages = [ "@example/notes" ];
  permission = "read-write";
  days = 90;
}
