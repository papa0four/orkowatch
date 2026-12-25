# Drops before the input hook.
nft -f - <<'E'
table inet host {
	chain in {
		type filter hook prerouting priority raw + 200; policy accept;
		ct state established,related accept
		iif "lo" accept
		tcp dport 22 accept
		drop
	}
}
E
