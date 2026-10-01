{
  description = "selo — KERI identity domain and canonical Zenoh naming";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    utils.url = "github:numtide/flake-utils";
    crane.url = "github:ipetkov/crane";
    fenix = {
      url = "github:nix-community/fenix";
      inputs = {
        nixpkgs.follows = "nixpkgs";
      };
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      utils,
      crane,
      fenix,
      ...
    }:
    utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        # Nix and rustup resolve the same pinned toolchain declaration.
        toolchain = fenix.packages.${system}.fromToolchainFile {
          file = ./rust-toolchain.toml;
          sha256 = "sha256-mvUGEOHYJpn3ikC5hckneuGixaC+yGrkMM/liDIDgoU=";
        };
        craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
        # commonCargoSources yields the cargo-relevant fileset; toSource
        # materializes it as the path crane's derivations require.
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            (craneLib.fileset.commonCargoSources ./.)
            ./crates/selo-kel/tests/corpus
          ];
        };
        commonArgs = {
          inherit src;
          pname = "selo-naming";
          version = "0.1.0";
          strictDeps = true;
        };
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
      in
      {
        # The single gate: `nix flake check` (build, test, fmt, clippy, doc,
        # doctest). Lanes mirror the sibling repos.
        checks = {
          selo-build = craneLib.cargoBuild (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoExtraArgs = "--workspace --all-targets";
            }
          );
          selo-test = craneLib.cargoTest (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoTestExtraArgs = "--workspace --all-targets";
            }
          );
          selo-fmt = craneLib.cargoFmt commonArgs;
          selo-clippy = craneLib.cargoClippy (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--workspace --all-targets -- --deny warnings";
            }
          );
          selo-doc = craneLib.cargoDoc (
            commonArgs
            // {
              inherit cargoArtifacts;
              env.RUSTDOCFLAGS = "--deny warnings";
              cargoDocExtraArgs = "--workspace --no-deps";
            }
          );
          selo-doctest = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              buildPhaseCargoCommand = "cargo test --locked --workspace --doc";
            }
          );
        };

        packages.default = self.checks.${system}.selo-build;

        formatter = pkgs.nixfmt;

        # Deliberately light: the shell builds no check derivations on entry —
        # verification is gated by `nix flake check`, and hooks stay silent so
        # agent and CI shells never block on decoration.
        devShells.default = craneLib.devShell {
          packages = with pkgs; [
            fenix.packages.${system}.rust-analyzer
          ];
        };
      }
    );
}
