# The issuer of `notes_mattermost_token` that the `issuers` check of the flake declares on notes, next to `mattermost/url`, the address of the server, and `mattermost/admin-token`, the personal access token of a System Admin.
{
  type = "mattermost-token";
  url = {
    secret = "mattermost/url";
  };
  credential = {
    secret = "mattermost/admin-token";
  };
  bot = "notes";
  days = 90;
}
