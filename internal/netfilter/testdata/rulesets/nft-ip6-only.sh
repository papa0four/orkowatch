# Filters IPv6 and leaves IPv4 open.
nft -f - <<'E'
table ip6 host {
	chain in {
		type filter hook input priority filter; policy accept;
		drop
	}
}
E
