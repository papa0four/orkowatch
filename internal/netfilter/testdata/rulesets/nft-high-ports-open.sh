# Drops by policy, and lets in every port from 1025, as the zone of Fedora Workstation does.
nft -f - <<'E'
table inet t {
 chain input {
  type filter hook input priority 0; policy drop;
  ct state established,related accept
  meta l4proto { icmp, ipv6-icmp } accept
  tcp dport { 22, 1025-65535 } accept
  udp dport 1025-65535 accept
 }
}
E
