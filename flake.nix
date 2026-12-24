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

        # Nix and rustup resolve the same pinned toolchain declaration
        # (including the wasm32-unknown-unknown target).
        toolchain =
          (fenix.packages.${system}.fromToolchainFile {
            file = ./rust-toolchain.toml;
            sha256 = "sha256-zm3dyIY2T414ZRR3EhLOvptzG6gta4WZUcawzMUWtqI=";
          }).overrideAttrs
            (previous: {
              nativeBuildInputs = (previous.nativeBuildInputs or [ ]) ++ compilerTools;
            });
        craneLib = (crane.mkLib pkgs).overrideToolchain toolchain;

        # Pinned nightly toolchain for on-demand Miri and sanitizer-instrumented fuzzing.
        miriToolchain =
          (
            (fenix.packages.${system}.toolchainOf {
              channel = "nightly";
              date = "2026-10-02";
              sha256 = "sha256-UKv9+N9X3oT/ezGItsrSqWgaQWVRhxLJ5QSUi/iW4rM=";
            }).withComponents
              [
                "cargo"
                "rustc"
                "rust-src"
                "rust-std"
                "miri"
                "llvm-tools-preview"
              ]
          ).overrideAttrs
            (previous: {
              nativeBuildInputs = (previous.nativeBuildInputs or [ ]) ++ compilerTools;
            });

        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.difference (pkgs.lib.fileset.unions [
            (craneLib.fileset.commonCargoSources ./.)
            ./crates/verify/tests/corpus
            ./crates/core/tests/corpus
            ./.cargo/mutants.toml
            (pkgs.lib.fileset.maybeMissing ./.cargo/mutants-baseline.json)
          ]) (pkgs.lib.fileset.maybeMissing ./fuzz);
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
        seloNodeAuditable = craneLib.buildPackage (
          commonArgs
          // {
            inherit cargoArtifacts;
            pname = "selo-node";
            cargoExtraArgs = "--package selo-node --bin selo-node --features postgres";
            doCheck = false;
            doNotPostBuildInstallCargoBinaries = true;
            dontStrip = true;
            nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.cargo-auditable ];
            buildPhaseCargoCommand = ''
              cargo auditable build --release --locked --package selo-node --bin selo-node --features postgres
            '';
            installPhaseCommand = ''
              mkdir -p "$out/bin"
              cp target/release/selo-node "$out/bin/selo-node"
            '';
          }
        );
        seloNodeImage = pkgs.dockerTools.buildLayeredImage {
          name = "ghcr.io/devrandom-labs/selo-node";
          tag = "latest";
          created = "1970-01-01T00:00:01Z";
          contents = [
            seloNodeAuditable
            pkgs.cacert
          ];
          fakeRootCommands = ''
            mkdir -p ./var/lib/selo ./run/selo
            chown 65532:65532 ./var/lib/selo ./run/selo
            chmod 0750 ./var/lib/selo ./run/selo
          '';
          enableFakechroot = true;
          config = {
            User = "65532:65532";
            Entrypoint = [ "${seloNodeAuditable}/bin/selo-node" ];
            ExposedPorts = {
              "7447/tcp" = { };
            };
            Env = [
              "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
            ];
            Labels = {
              "org.opencontainers.image.title" = "selo-node";
              "org.opencontainers.image.description" =
                "Pure-Bombay KERI witness, registrar, relay, and mesh router (zero HTTP/Axum)";
              "org.opencontainers.image.source" = "https://github.com/devrandom-labs/selo";
              "org.opencontainers.image.licenses" = "AGPL-3.0-only";
            };
          };
        };
      in
      {
        # The single gate: `nix flake check` (build, test, no_std, wasm32,
        # ast-grep, HLD §3.1 layer isolation, fmt, clippy, doc, and doctest).
        checks = {
          selo-ast-grep =
            pkgs.runCommand "selo-ast-grep"
              {
                nativeBuildInputs = [ pkgs.ast-grep ];
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = pkgs.lib.fileset.unions [
                    ./architecture/sgconfig.yml
                    ./architecture/rules
                    ./crates
                    ./tools
                    ./fuzz
                  ];
                };
              }
              ''
                cd "$src"
                ast-grep scan --config architecture/sgconfig.yml --error crates tools fuzz
                touch "$out"
              '';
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
              pnameSuffix = "-nostd";
              doInstallCargoArtifacts = false;
              buildPhaseCargoCommand = "cargo check --locked -p selo-verify -p selo-core --no-default-features";
            }
          );
          selo-wasm32 = craneLib.mkCargoDerivation (
            commonArgs
            // {
              cargoArtifacts = null;
              pnameSuffix = "-wasm32";
              doInstallCargoArtifacts = false;
              buildPhaseCargoCommand = "cargo build --locked -p selo-verify -p selo-core --no-default-features --target wasm32-unknown-unknown";
            }
          );
          selo-layer-isolation = craneLib.mkCargoDerivation (
            commonArgs
            // {
              cargoArtifacts = null;
              pnameSuffix = "-layer-isolation";
              doInstallCargoArtifacts = false;
              buildPhaseCargoCommand = ''
                check_forbidden() {
                  local crate="$1"
                  local pattern="$2"
                  shift 2
                  local tree
                  tree="$(cargo tree --locked --offline -p "$crate" --edges normal,build --target all "$@")"
                  if printf '%s\n' "$tree" | grep -Eq "$pattern"; then
                    echo "error: HLD §3.1 layer isolation violated for $crate ($*)" >&2
                    printf '%s\n' "$tree" | grep -E "$pattern" >&2
                    exit 1
                  fi
                }

                verify_core_banned='(^|[[:space:]])(mnesis|tokio|bombay|zenoh|axum|fjall|sqlx|jsonschema)([-_][a-z0-9_-]+)? v'
                bombay_banned='(^|[[:space:]])(axum|fjall|mnesis[-_]postgres|sqlx)([-_][a-z0-9_-]+)? v'
                actors_banned='(^|[[:space:]])((axum|fjall|mnesis[-_]fjall|mnesis[-_]postgres|sqlx)([-_][a-z0-9_-]+)?|[a-z0-9_-]*kms[a-z0-9_-]*) v'
                node_banned='(^|[[:space:]])axum([-_][a-z0-9_-]+)? v'
                push_banned='(^|[[:space:]])(axum|fjall|mnesis[-_]fjall|mnesis[-_]postgres|sqlx)([-_][a-z0-9_-]+)? v'
                gateway_banned='(^|[[:space:]])(fjall|mnesis[-_]fjall|mnesis[-_]postgres|sqlx)([-_][a-z0-9_-]+)? v'

                check_forbidden selo-verify "$verify_core_banned" --no-default-features
                check_forbidden selo-verify "$verify_core_banned"
                check_forbidden selo-verify "$verify_core_banned" --all-features
                check_forbidden selo-core "$verify_core_banned" --no-default-features
                check_forbidden selo-core "$verify_core_banned"
                check_forbidden selo-core "$verify_core_banned" --all-features
                check_forbidden selo-bombay "$bombay_banned"
                check_forbidden selo-bombay "$bombay_banned" --all-features
                check_forbidden selo-actors "$actors_banned"
                check_forbidden selo-actors "$actors_banned" --all-features
                check_forbidden selo-node "$node_banned"
                check_forbidden selo-node "$node_banned" --all-features
                check_forbidden selo-push "$push_banned"
                check_forbidden selo-push "$push_banned" --all-features
                check_forbidden selo-gateway "$gateway_banned"
                check_forbidden selo-gateway "$gateway_banned" --all-features
              '';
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
          selo-postgres-test = craneLib.cargoTest (
            commonArgs
            // {
              inherit cargoArtifacts;
              pnameSuffix = "-postgres-test";
              nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.postgresql ];
              cargoTestExtraArgs = "-p selo-node --features postgres --test postgres_store_conformance";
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
              pnameSuffix = "-doctest";
              doInstallCargoArtifacts = false;
              buildPhaseCargoCommand = "cargo test --locked --workspace --doc";
            }
          );
          selo-node-smoke =
            pkgs.runCommand "selo-node-smoke"
              {
                nativeBuildInputs = [
                  seloNodeAuditable
                  pkgs.jq
                ];
              }
              ''
                help_out="$(selo-node --help)"
                printf '%s\n' "$help_out" | grep -q "Pure-Bombay KERI witness"
                ver_out="$(selo-node --version)"
                printf '%s\n' "$ver_out" | grep -q "selo-node"
                touch "$out"
              '';
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          selo-node-image-smoke =
            pkgs.runCommand "selo-node-image-smoke"
              {
                nativeBuildInputs = [
                  pkgs.gnutar
                  pkgs.gzip
                  pkgs.jq
                ];
              }
              ''
                mkdir -p unpacked
                tar -xf "${seloNodeImage}" -C unpacked
                cfg_file="$(jq -r '.[0].Config' unpacked/manifest.json)"
                user="$(jq -r '.config.User' "unpacked/$cfg_file")"
                test "$user" = "65532:65532"
                entry="$(jq -r '.config.Entrypoint[0]' "unpacked/$cfg_file")"
                printf '%s\n' "$entry" | grep -q "/bin/selo-node$"
                # Verify minimal closure contains zero /bin/sh or /bin/bash
                for layer in $(jq -r '.[0].Layers[]' unpacked/manifest.json); do
                  if tar -tf "unpacked/$layer" | grep -Eq '(^|/)bin/(sh|bash)$'; then
                    echo "error: minimal selo-node OCI image must not contain a shell" >&2
                    exit 1
                  fi
                done
                touch "$out"
              '';
        };

        packages = {
          default = self.checks.${system}.selo-build;
          selo-node = seloNodeAuditable;
          mutants = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              pnameSuffix = "-mutants";
              doInstallCargoArtifacts = false;
              doCheck = false;
              nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [
                pkgs.cargo-mutants
                pkgs.cargo-nextest
              ];
              buildPhaseCargoCommand = ''
                set -o pipefail
                campaign_status=0
                PROPTEST_CASES=64 cargo-mutants mutants \
                  --package selo-verify --package selo-core \
                  --test-tool nextest --test-workspace false --jobs 2 \
                  --no-shuffle --colors never \
                  --minimum-test-timeout 60 \
                  --output "$out" || campaign_status=$?
                cargo run --locked --release -p mutants-gate -- \
                  check "$out/mutants.out" "$PWD/.cargo/mutants-baseline.json" \
                  | tee "$out/mutants-gate-report.txt"
                # Exit 2 reports survivors, which mutants-gate judges against the baseline.
                case "$campaign_status" in
                  0|2) ;;
                  *) exit "$campaign_status" ;;
                esac
              '';
            }
          );
          mutants-sweep = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              pnameSuffix = "-mutants-sweep";
              doInstallCargoArtifacts = false;
              doCheck = false;
              nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [
                pkgs.cargo-mutants
                pkgs.cargo-nextest
              ];
              buildPhaseCargoCommand = ''
                PROPTEST_CASES=64 cargo-mutants mutants \
                  --package selo-verify --package selo-core \
                  --test-tool nextest --test-workspace false --jobs 2 \
                  --no-shuffle --colors never \
                  --minimum-test-timeout 60 \
                  --output "$out" || true
                if [ -f "$PWD/.cargo/mutants-baseline.json" ]; then
                  cargo run --locked --release -p mutants-gate -- \
                    emit-baseline "$out/mutants.out" "$PWD/.cargo/mutants-baseline.json" \
                    > "$out/mutants-baseline.json"
                else
                  cargo run --locked --release -p mutants-gate -- \
                    emit-baseline "$out/mutants.out" \
                    > "$out/mutants-baseline.json"
                fi
                cp -f "$out/mutants.out/missed.txt" "$out/missed.txt" 2>/dev/null || true
                cp -f "$out/mutants.out/timeout.txt" "$out/timeout.txt" 2>/dev/null || true
              '';
            }
          );
        }
        // pkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          selo-node-image = seloNodeImage;
        };

        formatter = pkgs.nixfmt;

        devShells.default = craneLib.devShell {
          packages = with pkgs; [
            ast-grep
            cargo-deny
            cargo-mutants
            cargo-nextest
            jq
            just
            nixfmt
            pkg-config
            postgresql
            fenix.packages.${system}.rust-analyzer
          ];
        };

        # `nix develop .#miri` — pinned nightly toolchain for Miri verification.
        devShells.miri = pkgs.mkShell {
          packages = [ miriToolchain ] ++ compilerTools;
          shellHook = ''
            echo "selo MIRI shell — nightly-2026-10-02, on-demand only."
            echo "  cargo miri setup"
            echo "  MIRIFLAGS=\"-Zmiri-many-seeds=0..4\" cargo miri test --locked -p selo-core -p selo-verify"
          '';
        };

        # `nix develop .#fuzz` — pinned nightly toolchain with cargo-bolero and cargo-fuzz.
        devShells.fuzz = pkgs.mkShell {
          packages = [
            miriToolchain
            pkgs.cargo-bolero
            pkgs.cargo-fuzz
          ]
          ++ compilerTools
          ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
            pkgs.binutils
            pkgs.libunwind
          ];
          LD_LIBRARY_PATH = pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux (
            pkgs.lib.makeLibraryPath [ pkgs.stdenv.cc.cc.lib ]
          );
          shellHook = ''
            echo "selo fuzz shell — nightly-2026-10-02, on-demand only."
            echo "  cd fuzz && cargo test --locked --no-fail-fast"
            echo "  cd fuzz && cargo bolero test verify_kel_stream_never_panics --engine libfuzzer --sanitizer address"
          '';
        };
      }
    );
}
