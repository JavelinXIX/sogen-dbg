{
  description = "sogen-dbg development environment";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }: let
    system = "x86_64-linux";
    pkgs = import nixpkgs { inherit system; };
    python = pkgs.python3.withPackages (p: [
      p.pyside6
      p.capstone
      p.pytest
      p.setuptools
    ]);
  in {
    devShells.${system}.default = pkgs.mkShell {
      packages = [ python pkgs.qt6.qtbase ];
      shellHook = ''
        export PYTHONPATH="$PWD/src''${PYTHONPATH:+:$PYTHONPATH}"
      '';
    };
  };
}
