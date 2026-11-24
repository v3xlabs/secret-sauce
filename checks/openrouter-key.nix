# The issuer of `openrouter/acme` that the `issuers` check of the flake declares on notes.
{
  type = "openrouter-key";
  limit = 25;
  limit_reset = "monthly";
  days = 90;
}
