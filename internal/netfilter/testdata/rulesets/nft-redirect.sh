# may be unclear
# protects nothing
# Sends one port to another.
nft -f - <<'E'
table inet t {
 chain pre {
  type nat hook prerouting priority -100;
  tcp dport 80 redirect to :8080
 }
}
E
