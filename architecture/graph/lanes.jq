def path_lane:
  split("/") as $p |
  ($p[0] // "") as $root |
  ($p[1] // "") as $area |
  if $root == "crates" and ($area | IN("verify", "core")) then "identity"
  elif $root == "crates" and ($area | IN("bombay", "node")) then "network"
  elif ($root | IN("flake.nix", "flake.lock", "justfile", ".github", "deny.toml", "ops", "rust-toolchain.toml")) then "nix"
  else "shared"
  end;
