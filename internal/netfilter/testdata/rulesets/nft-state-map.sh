# Decides by a verdict map on the connection.
nft -f - <<'E'
table inet host {
	chain new {
		tcp dport { 22, 443 } accept
		reject
	}
	chain in {
		type filter hook input priority filter; policy accept;
		ct state vmap { established : accept, related : accept, invalid : drop, new : jump new }
	}
}
E
