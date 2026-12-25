# may be unclear
# protects nothing
# Sends a port over IPv4 to another host, and leaves it as it is over IPv6.
nft -f - <<'E'
table inet t {
 chain pre {
  type nat hook prerouting priority -100;
  tcp dport 80 dnat ip to 198.51.100.7:80
 }
}
E
