# The issuer of `github/pat` that the `issuers` check of the flake declares on notes.
{
  type = "github-pat";
  account = "example";
  repositories = [ "notes" ];
  permissions = {
    contents = "read";
    issues = "write";
    pull_requests = "write";
  };
  days = 90;
}
