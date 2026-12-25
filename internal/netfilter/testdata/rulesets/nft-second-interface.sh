# Drops by policy, and lets in all that another interface receives.
nft -f - <<'E'
table inet t {
 chain input {
  type filter hook input priority 0; policy drop;
  iifname "eth1" accept
 }
}
E
