# Drops by a range of marks, which nft compares in the network's byte order.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook input priority filter; policy accept;
		meta mark set 300
		meta mark 256-512 drop
	}
}
E
