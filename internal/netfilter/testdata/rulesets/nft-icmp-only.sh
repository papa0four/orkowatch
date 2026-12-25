# Drops ICMP and lets in the rest.
# protects nothing
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		meta l4proto { icmp, ipv6-icmp } drop
	}
}
E
