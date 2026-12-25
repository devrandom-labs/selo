def path_lane:
  split("/") as $p |
  ($p[0] // "") as $root |
  ($p[1] // "") as $area |
  if $root == "crates" and ($area | IN("verify", "core", "schemas")) then "identity"
  elif $root == "fuzz" then "identity"
  elif $root == "crates" and ($area | IN("bombay", "actors", "store-conformance", "node", "kms-pkcs11", "push")) then "network"
  elif $root == "crates" and ($area | IN("gateway", "dev", "ffi", "mobile", "wasm")) then "edge"
  elif ($root | IN("packages", "apps")) then "edge"
  elif ($root | IN("flake.nix", "flake.lock", "nix", "justfile", ".github", "deny.toml", "ops", "rust-toolchain.toml", "tools")) then "nix"
  else "shared"
  end;

def lane($p): $p | path_lane;
