{
  description = "selo — KERI identity platform (hosted network services and multi-platform client/verifier libraries)";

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
        compilerTools = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isDarwin [ pkgs.darwin.cctools ];

        # Nix and rustup resolve the same pinned toolchain declaration.
        toolchain =
          (fenix.packages.${system}.fromToolchainFile {
            file = ./rust-toolchain.toml;
            sha256 = "sha256-zm3dyIY2T414ZRR3EhLOvptzG6gta4WZUcawzMUWtqI=";
          }).overrideAttrs
            (previous: {
              nativeBuildInputs = (previous.nativeBuildInputs or [ ]) ++ compilerTools;
            });
        craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            (craneLib.fileset.commonCargoSources ./.)
            ./crates/verify/tests/corpus
          ];
        };
        commonArgs = {
          inherit src;
          pname = "selo";
          version = "0.1.0";
          strictDeps = true;
          nativeBuildInputs =
            with pkgs;
            [
              pkg-config
            ]
            ++ compilerTools;
        };
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
      in
      {
        # The single gate: `nix flake check` (build, test, fmt, clippy, doc,
        # doctest, and no_std checks for selo-verify & selo-core).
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
          selo-nostd = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              buildPhaseCargoCommand = "cargo check --locked -p selo-verify -p selo-core --no-default-features";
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

        devShells.default = craneLib.devShell {
          packages = with pkgs; [
            ast-grep
            jq
            just
            pkg-config
            fenix.packages.${system}.rust-analyzer
          ];
        };
      }
    );
}
