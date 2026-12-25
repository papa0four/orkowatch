# Filters IPv4 and leaves IPv6 open.
nft -f - <<'E'
table ip host {
	chain in {
		type filter hook input priority filter; policy accept;
		ct state established,related accept
		tcp dport 22 accept
		drop
	}
}
E
