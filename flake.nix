{
  description = "desinfect: NixOS live ISO for offline analysis and cleanup of Windows machines";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      # Local settings (Wi-Fi, SSH key, keymap, timezone, signature and rule
      # directories) are passed with --impure as a JSON file in $DESINFECT_LOCAL
      # (see build-iso.sh). Without it you get a generic ISO with no network
      # access and no signatures.
      localFile = builtins.getEnv "DESINFECT_LOCAL";
      local = if localFile == "" then { } else builtins.fromJSON (builtins.readFile localFile);
      desinfect = nixpkgs.lib.nixosSystem {
        specialArgs = { inherit local; };
        modules = [
          ./iso/desinfect.nix
          { nixpkgs.hostPlatform = system; }
        ];
      };
    in
    {
      nixosConfigurations.desinfect = desinfect;
      packages.${system} = {
        iso = desinfect.config.system.build.isoImage;
        default = self.packages.${system}.iso;
      };
    };
}
