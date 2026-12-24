# Marks a packet in one chain and drops it by the mark in another.
nft -f - <<'E'
table inet host {
	chain marks {
		type filter hook prerouting priority mangle; policy accept;
		tcp dport 22 accept
		meta mark set 0x1
	}
	chain in {
		type filter hook input priority filter; policy accept;
		meta mark 0x1 drop
	}
}
E
