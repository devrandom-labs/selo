{
  description = "selo — the KERI identity layer for bombay-keri: pure identity semantics, Mnesis mapping, Bombay composition";

  inputs = {
    # Pinned to the revisions the scaffold originally verified green (the
    # September nixpkgs carries rustsec-advisory-db; crane/fenix track it).
    nixpkgs.url = "github:nixos/nixpkgs/b1b875982b17dabde9b4a37f3e229e74913e6db3";
    utils.url = "github:numtide/flake-utils/11707dc2f618dd54ca8739b309ec4fc024de578b";
    crane.url = "github:ipetkov/crane/eb35abda9f232cc6610b1d1e3200d15c49b7ac54";
    fenix = {
      url = "github:nix-community/fenix/f8ac2cd5626cc565f546e1053ab4591cfe0b3ea9";
      inputs.nixpkgs.follows = "nixpkgs";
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

        # Nix and rustup resolve the same pinned toolchain declaration
        # (rust-toolchain.toml, stable 1.98.1). The hash is verified from the
        # official Rust channel manifest for 1.98.1.
        toolchain = fenix.packages.${system}.fromToolchainFile {
          file = ./rust-toolchain.toml;
          sha256 = "sha256-p8h3Sl/YRByZfZTAKXdsvF6xEenXKrXSVvpphmZENH4=";
        };
        craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;

        # commonCargoSources yields the cargo-relevant fileset (manifests,
        # lockfile, sources); toSource materializes it for crane's derivations.
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = craneLib.fileset.commonCargoSources ./.;
        };

        commonArgs = {
          inherit src;
          pname = "selo";
          version = "0.1.0";
          strictDeps = true;
        };

        cargoArtifacts = craneLib.buildDepsOnly commonArgs;

        # RustSec advisory database, pinned to an upstream revision and
        # fetched as a fixed-output derivation — the audit check stays
        # sandboxed (no network at check build time).
        advisoryDb = pkgs.fetchFromGitHub {
          owner = "rustsec";
          repo = "advisory-db";
          rev = "f58ccfe51a5954186716998f01360d1079a8a3a5";
          hash = "sha256-9G/YiuNWxitsculPmQRtEL/eeT9jfWY5Xiq5Hk8Lr38=";
        };
      in
      {
        # The single aggregate gate: `nix flake check -L`. Lanes mirror the
        # sibling repos: cargo correctness, formatting, supply chain, and the
        # selo-core portability planes (no_std, wasm32).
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
              cargoTestExtraArgs = "--workspace --all-targets --all-features";
            }
          );
          selo-fmt = craneLib.cargoFmt commonArgs;
          selo-clippy = craneLib.cargoClippy (
            commonArgs
            // {
              inherit cargoArtifacts;
              cargoClippyExtraArgs = "--workspace --all-targets --all-features -- --deny warnings";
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

          # Portability planes for selo-core: the alloc-only (no_std) mode and
          # the wasm32 target both compile with std disabled.
          selo-nostd = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              buildPhaseCargoCommand = "cargo build --locked -p selo-core --no-default-features --features alloc";
            }
          );
          selo-wasm = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              buildPhaseCargoCommand = "cargo build --locked -p selo-core --target wasm32-unknown-unknown --no-default-features --features alloc";
            }
          );

          # Supply chain: RustSec advisories (cargo-audit, nixpkgs-pinned
          # advisory DB) and the license/ban registries (cargo-deny, offline
          # lanes only — the deny.yml workflow covers advisories on CI).
          selo-audit = pkgs.stdenv.mkDerivation {
            pname = "crate-audit";
            version = "0.0.0";
            # cargo: `audit` is dispatched as a cargo subcommand.
            nativeBuildInputs = [
              pkgs.cargo
              pkgs.cargo-audit
            ];
            # No src: the lockfile and advisory DB are consumed by store path.
            dontUnpack = true;
            buildPhase = ''
              cargo audit --file ${./Cargo.lock} --db ${advisoryDb} --no-fetch --stale
            '';
            installPhase = "touch $out";
          };
          # cargo-deny's license/ban checks shell into cargo for the cached
          # registry, so this runs under crane with the warm cargoArtifacts
          # CARGO_HOME (offline).
          selo-deny = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              nativeBuildInputs = [ pkgs.cargo-deny ];
              buildPhaseCargoCommand = "cargo deny check licenses bans";
            }
          );

          # Flake/TOML hygiene.
          selo-tomlfmt = pkgs.stdenv.mkDerivation {
            pname = "selo-tomlfmt";
            version = "0.1.0";
            nativeBuildInputs = [ pkgs.taplo ];
            # No src: manifests are formatted by store path.
            dontUnpack = true;
            buildPhase = ''
              taplo format --check --config ${./taplo.toml} ${./Cargo.toml} ${./rust-toolchain.toml} \
                ${./rustfmt.toml} ${./clippy.toml} ${./taplo.toml} ${./deny.toml} \
                ${./crates/selo-core/Cargo.toml} ${./crates/selo-mnesis/Cargo.toml} \
                ${./crates/selo-bombay/Cargo.toml} ${./crates/selo-naming/Cargo.toml}
            '';
            installPhase = "touch $out";
          };
          selo-deadnix = pkgs.runCommand "selo-deadnix" { } ''
            ${pkgs.deadnix}/bin/deadnix --fail ${./flake.nix}
            touch $out
          '';
          selo-nixfmt = pkgs.runCommand "selo-nixfmt" { } ''
            ${pkgs.nixfmt}/bin/nixfmt --check ${./flake.nix}
            touch $out
          '';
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
