# Drops all that is not in a set.
nft -f - <<'E'
table inet host {
	set trusted {
		type ipv4_addr; flags interval
		elements = { 198.51.100.0/24, 203.0.113.9 }
	}
	chain in {
		type filter hook input priority filter; policy accept;
		ip saddr != @trusted drop
		meta nfproto ipv6 drop
	}
}
E
