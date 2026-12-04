{
  description = "Minizign Flake";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs, ... }: {
    packages = builtins.mapAttrs (
      _: pkgs:
      let
        minizign = pkgs.callPackage ./package.nix { };
      in
      {
        inherit minizign;
        default = minizign;
      }
    ) nixpkgs.legacyPackages;

    apps = builtins.mapAttrs (system: _: {
      default = {
        type = "app";
        program = "${self.packages.${system}.default}/bin/minizign";
      };
    }) nixpkgs.legacyPackages;
  };
}
