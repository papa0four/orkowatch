# Two chains of one priority, of which the later is run first and exempts packets from tracking.
nft -f - <<'E'
table inet t {
 chain first {
  type filter hook prerouting priority -300; policy drop;
  ct state untracked accept
 }
 chain second {
  type filter hook prerouting priority -300; policy accept;
  notrack
 }
}
E
