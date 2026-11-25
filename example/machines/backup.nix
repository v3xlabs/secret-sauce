{ self, ... }:
{
  imports = [
    self.nixosModules.rsync
    self.nixosModules.mirror
  ];

  sauce.recipient = "age1994ulldhymntg08vsp0ugv3m96mf4jxlc2sldhnkdm0uw5awfaesdjesqc";
}
