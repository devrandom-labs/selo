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

        kaniBundle = import ./nix/kani.nix {
          inherit
            pkgs
            fenix
            system
            compilerTools
            ;
        };

        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.difference (pkgs.lib.fileset.unions [
            (craneLib.fileset.commonCargoSources ./.)
            ./architecture/layer-isolation.sh
            ./crates/schemas/schemas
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
          CARGO_PROFILE_RELEASE_DEBUG = "0";
          CARGO_PROFILE_DEV_DEBUG = "0";
          nativeBuildInputs =
            with pkgs;
            [
              pkg-config
            ]
            ++ compilerTools;
        };
        cargoArtifacts = craneLib.buildDepsOnly commonArgs;
        cargoArtifactsAllFeatures = craneLib.buildDepsOnly (
          commonArgs
          // {
            pname = "selo-all-features";
            cargoExtraArgs = "--workspace --all-features";
          }
        );
        # The software PKCS#11 module tests sign with in place of a hardware one.
        softhsmModule = "${pkgs.softhsm}/lib/softhsm/libsofthsm2.so";
        seloNodeAuditable = craneLib.buildPackage (
          commonArgs
          // {
            cargoArtifacts = cargoArtifactsAllFeatures;
            pname = "selo-node";
            cargoExtraArgs = "--package selo-node --bin selo-node --features postgres,gcp-kms";
            doCheck = false;
            doNotPostBuildInstallCargoBinaries = true;
            dontStrip = true;
            nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.cargo-auditable ];
            buildPhaseCargoCommand = ''
              cargo auditable build --release --locked --package selo-node --bin selo-node --features postgres,gcp-kms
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
        seloKmsPkcs11Auditable = craneLib.buildPackage (
          commonArgs
          // {
            inherit cargoArtifacts;
            pname = "selo-kms-pkcs11";
            cargoExtraArgs = "--package selo-kms-pkcs11 --bin selo-kms-pkcs11";
            doCheck = false;
            doNotPostBuildInstallCargoBinaries = true;
            dontStrip = true;
            nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.cargo-auditable ];
            buildPhaseCargoCommand = ''
              cargo auditable build --release --locked --package selo-kms-pkcs11 --bin selo-kms-pkcs11
            '';
            installPhaseCommand = ''
              mkdir -p "$out/bin"
              cp target/release/selo-kms-pkcs11 "$out/bin/selo-kms-pkcs11"
            '';
          }
        );
        # Holds no PKCS#11 module: the operator mounts the vendor's.
        seloKmsPkcs11Image = pkgs.dockerTools.buildLayeredImage {
          name = "ghcr.io/devrandom-labs/selo-kms-pkcs11";
          tag = "latest";
          created = "1970-01-01T00:00:01Z";
          contents = [ seloKmsPkcs11Auditable ];
          fakeRootCommands = ''
            mkdir -p ./run/selo
            chown 65532:65532 ./run/selo
            chmod 0700 ./run/selo
          '';
          enableFakechroot = true;
          config = {
            User = "65532:65532";
            Entrypoint = [ "${seloKmsPkcs11Auditable}/bin/selo-kms-pkcs11" ];
            Labels = {
              "org.opencontainers.image.title" = "selo-kms-pkcs11";
              "org.opencontainers.image.description" =
                "PKCS#11 signing sidecar for Selo witness nodes, served over a Unix domain socket";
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
          selo-antigame-selftest =
            pkgs.runCommandCC "selo-antigame-selftest"
              {
                nativeBuildInputs = [
                  toolchain
                  pkgs.ast-grep
                  pkgs.bash
                  pkgs.git
                  pkgs.jq
                ]
                ++ compilerTools;
                src = pkgs.lib.fileset.toSource {
                  root = ./.;
                  fileset = ./architecture;
                };
              }
              ''
                export HOME="$TMPDIR"
                bash "$src/architecture/tests/antigame_selftest.sh"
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
              nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.softhsm ];
              SOFTHSM2_MODULE = softhsmModule;
              cargoTestExtraArgs = "--workspace --all-targets";
            }
          );
          selo-nostd = craneLib.mkCargoDerivation (
            commonArgs
            // {
              inherit cargoArtifacts;
              pnameSuffix = "-nostd";
              doInstallCargoArtifacts = false;
              buildPhaseCargoCommand = "cargo check --locked -p selo-verify -p selo-core -p selo-schemas --no-default-features";
            }
          );
          selo-wasm32 = craneLib.mkCargoDerivation (
            commonArgs
            // {
              cargoArtifacts = null;
              pnameSuffix = "-wasm32";
              doInstallCargoArtifacts = false;
              buildPhaseCargoCommand = "cargo build --locked -p selo-verify -p selo-core -p selo-schemas --no-default-features --target wasm32-unknown-unknown";
            }
          );
          selo-layer-isolation = craneLib.mkCargoDerivation (
            commonArgs
            // {
              cargoArtifacts = null;
              pnameSuffix = "-layer-isolation";
              doInstallCargoArtifacts = false;
              nativeBuildInputs = (commonArgs.nativeBuildInputs or [ ]) ++ [ pkgs.jq ];
              buildPhaseCargoCommand = ''
                bash architecture/layer-isolation.sh --offline
              '';
            }
          );
          selo-fmt = craneLib.cargoFmt commonArgs;
          selo-clippy = craneLib.cargoClippy (
            commonArgs
            // {
              cargoArtifacts = cargoArtifactsAllFeatures;
              cargoClippyExtraArgs = "--workspace --all-targets --all-features -- --deny warnings";
            }
          );
          selo-postgres-test = craneLib.cargoTest (
            commonArgs
            // {
              cargoArtifacts = cargoArtifactsAllFeatures;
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
              buildPhaseCargoCommand = "cargo test --locked --release --workspace --doc";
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
          selo-kms-pkcs11-smoke =
            pkgs.runCommand "selo-kms-pkcs11-smoke"
              {
                nativeBuildInputs = [ seloKmsPkcs11Auditable ];
              }
              ''
                help_out="$(selo-kms-pkcs11 --help)"
                printf '%s\n' "$help_out" | grep -q "PKCS#11 signing sidecar"
                test "$(selo-kms-pkcs11 --version)" = "selo-kms-pkcs11 0.1.0"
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
          selo-kms-pkcs11-image-smoke =
            pkgs.runCommand "selo-kms-pkcs11-image-smoke"
              {
                nativeBuildInputs = [
                  pkgs.gnutar
                  pkgs.gzip
                  pkgs.jq
                ];
              }
              ''
                mkdir -p unpacked
                tar -xf "${seloKmsPkcs11Image}" -C unpacked
                cfg_file="$(jq -r '.[0].Config' unpacked/manifest.json)"
                test "$(jq -r '.config.User' "unpacked/$cfg_file")" = "65532:65532"
                jq -r '.config.Entrypoint[0]' "unpacked/$cfg_file" | grep -q "/bin/selo-kms-pkcs11$"
                for layer in $(jq -r '.[0].Layers[]' unpacked/manifest.json); do
                  tar --numeric-owner -tvf "unpacked/$layer" >> listing
                done
                if grep -Eq '/bin/(sh|bash)( |$)' listing; then
                  echo "error: minimal selo-kms-pkcs11 OCI image must not contain a shell" >&2
                  exit 1
                fi
                # Only the sidecar's own user may enter the socket folder.
                grep -Eq '^drwx------ 65532/65532 .* (\./)?run/selo/$' listing
                touch "$out"
              '';
        };

        packages = {
          default = self.checks.${system}.selo-build;
          selo-node = seloNodeAuditable;
          selo-kms-pkcs11 = seloKmsPkcs11Auditable;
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
                  --test-tool nextest --test-workspace false --jobs "''${NIX_BUILD_CORES:-4}" \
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
                  --test-tool nextest --test-workspace false --jobs "''${NIX_BUILD_CORES:-4}" \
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
          selo-kms-pkcs11-image = seloKmsPkcs11Image;
        };

        formatter = pkgs.nixfmt;

        devShells.default = craneLib.devShell {
          SOFTHSM2_MODULE = softhsmModule;
          packages = with pkgs; [
            ast-grep
            cargo-deny
            cargo-mutants
            cargo-nextest
            jq
            just
            nixfmt
            nodejs_22
            pkg-config
            pnpm
            postgresql
            softhsm
            fenix.packages.${system}.rust-analyzer
          ];
        };

        # `nix develop .#kani` — pinned Kani 0.68.0 CBMC model-checking bundle.
        devShells.kani = pkgs.mkShell {
          packages = [
            kaniBundle.kani
            kaniBundle.kaniToolchain
          ]
          ++ compilerTools;
          shellHook = ''
            echo "selo Kani 0.68.0 shell — hermetic CBMC bit-vector verifier."
            echo "  cargo kani --version"
            echo "  cargo kani -p selo-verify -p selo-core --no-default-features"
          '';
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
            echo "  cd fuzz && cargo test --locked --no-fail-fast -- --test-threads=1"
            echo "  cd fuzz && cargo bolero test verify_kel_stream_never_panics --engine libfuzzer --sanitizer address"
          '';
        };
      }
    );
}
